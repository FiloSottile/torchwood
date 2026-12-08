// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// TODO test constant flushing mode

package pmem

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"testing"
)

// skipIfRaceDarwin skips tests that reopen memory images many times. Each
// open reserves a large address space span, and on macOS these collide with
// the race detector's fixed heap layout, crashing the runtime with "too many
// address space collisions for -race mode".
func skipIfRaceDarwin(t testing.TB) {
	if raceEnabled && runtime.GOOS == "darwin" {
		t.Skip("skipping under the race detector on macOS")
	}
}

func TestRecovery(t *testing.T) {
	skipIfRaceDarwin(t)
	for i := range 10 {
		t.Run(fmt.Sprint(i), testRecovery)
	}
}

func testRecovery(t *testing.T) {
	tmp := make([]byte, 1000)

	oldPatch := maxPatch
	oldMem := maxMem
	oldDiskBuf := maxDiskBuf
	defer func() {
		maxPatch = oldPatch
		maxMem = oldMem
		maxDiskBuf = oldDiskBuf
	}()

	maxPatch = 256
	maxMem = 1 << 20
	maxDiskBuf = 16

	tt := &tester{t: t}
	for i := range tt.file {
		tt.file[i].tester = tt
	}
	tt.disk.tester = tt
	tt.disk.isDisk = true

	mem, err := Create("magic", &tt.file[0], &tt.file[1], &tt.disk)
	if err != nil {
		t.Fatal(err)
	}
	tt.setMem(mem)
	tt.markOK()

	const (
		MaxOff   = 100
		MaxCount = 100
	)
	var diskOff int64
	for range 1000 {
		switch rand.N(12) {
		case 0, 1, 2, 3, 4:
			// Write many random memory sections,
			// more than will fit in a single patch block.
			for range 5 {
				off := rand.N(MaxOff)
				n := 1 + rand.N(MaxCount)
				tt.t.Logf("mutate %#x+%#x", off, n)
				_, err := mem.Expand(off + n)
				tt.markOK()
				check(tt.t, err)
				check(tt.t, mem.Mutate(mem.Data()[off:off+n], randFill(tmp[:n])))
			}

		case 5, 6, 7, 8:
			// Write a pair of grouped updates.
			// Have to limit to single patch block but try to use
			// almost the entire block so that a flush will be needed.
			n := maxPatch - 4*(maxVarint+1)
			n1 := 1 + rand.N(n-1)
			n2 := n - n1
			off1 := rand.N(MaxOff)
			off2 := rand.N(MaxOff)
			tt.t.Logf("begingroup (len=%#x)", len(mem.mem))
			check(tt.t, mem.BeginGroup())
			_, err := mem.Expand(off1 + n1)
			check(tt.t, err)
			tt.t.Logf("mutate %#x+%#x", off1, n1)
			check(tt.t, mem.Mutate(mem.Data()[off1:off1+n1], randFill(tmp[:n1])))
			_, err = mem.Expand(off2 + n2)
			check(tt.t, err)
			tt.t.Logf("mutate %#x+%#x", off2, n2)
			check(tt.t, mem.Mutate(mem.Data()[off2:off2+n2], randFill(tmp[:n2])))
			tt.t.Logf("endgroup")
			tt.markOK()
			check(tt.t, mem.EndGroup())

		case 9, 10:
			// Write to disk, sometimes overwriting existing data.
			dn := 1 + rand.N(20)
			off := diskOff
			if diskOff > 0 && rand.N(2) == 0 {
				off = rand.Int64N(diskOff)
			}
			tt.t.Logf("writedisk %#x+%#x", off, dn)
			tt.markOK()
			check(tt.t, mem.WriteDisk(randFill(tmp[:dn]), off))
			diskOff = max(diskOff, off+int64(dn))

		case 11:
			// Sync.
			tt.t.Logf("sync")
			check(tt.t, mem.Sync())
		}
	}

	check(t, mem.Release())
	check(t, mem.UnsafeUnmap())
}

func TestDiskSizeAfterCompaction(t *testing.T) {
	skipIfRaceDarwin(t)
	oldPatch := maxPatch
	oldMem := maxMem
	defer func() {
		maxPatch = oldPatch
		maxMem = oldMem
	}()

	maxPatch = 256
	maxMem = 1 << 16

	// Use simple testFiles with a tester that doesn't do reopens.
	// Setting tt.mem = nil prevents try() from doing anything.
	var file [2]testFile
	var disk testFile
	disk.isDisk = true

	tt := &tester{t: t}
	for i := range file {
		file[i].tester = tt
	}
	disk.tester = tt
	tt.valid = make(map[string]bool)

	mem, err := Create("magic", &file[0], &file[1], &disk)
	if err != nil {
		t.Fatal(err)
	}
	// Don't set tt.mem - this keeps try() from reopening on every write.

	// Write some disk data so diskSize > 0.
	diskData := make([]byte, 50)
	randFill(diskData)
	check(t, mem.WriteDisk(diskData, 0))
	if mem.DiskSize() != 50 {
		t.Fatalf("DiskSize = %d, want 50", mem.DiskSize())
	}

	// Write enough memory mutations to trigger compaction.
	// Compaction starts when the current file exceeds 2× the tree size.
	// With maxPatch=256 and small memory, a few flushes will do it.
	tmp := make([]byte, 100)
	for i := range 200 {
		off := i % 50
		_, err := mem.Expand(off + 100)
		check(t, err)
		check(t, mem.Mutate(mem.Data()[off:off+100], randFill(tmp)))
	}
	// Sync to finalize any in-progress compaction.
	check(t, mem.Sync())

	wantDiskSize := mem.DiskSize()
	if wantDiskSize != 50 {
		t.Fatalf("DiskSize before reopen = %d, want 50", wantDiskSize)
	}

	// Simulate a crash by reopening from the current file state.
	diskClone := disk.clone()
	diskClone.tester = tt
	diskClone.isDisk = true
	mem2, err := Open("magic", file[0].clone(), file[1].clone(), diskClone)
	if err != nil {
		t.Fatalf("reopen after compaction: %v", err)
	}
	if mem2.DiskSize() != wantDiskSize {
		t.Fatalf("after compaction reopen: DiskSize = %d, want %d", mem2.DiskSize(), wantDiskSize)
	}
	check(t, mem2.Release())
	check(t, mem2.UnsafeUnmap())

	check(t, mem.Release())
	check(t, mem.UnsafeUnmap())
}

func TestWriteAfterOpen(t *testing.T) {
	skipIfRaceDarwin(t)
	tt := &tester{t: t}
	for i := range tt.file {
		tt.file[i].tester = tt
	}
	tt.disk.tester = tt
	tt.disk.isDisk = true

	m, err := Create("magic", &tt.file[0], &tt.file[1], &tt.disk)
	if err != nil {
		t.Fatal(err)
	}
	tt.setMem(m)
	createdID := m.id
	if createdID == [16]byte{} {
		t.Fatal("created ID is zero")
	}
	first := []byte("written before reopen")
	_, err = m.Expand(len(first))
	check(t, err)
	check(t, m.Mutate(m.Data(), first))
	firstDisk := []byte("disk data")
	check(t, m.WriteDisk(firstDisk, 0))
	check(t, m.Sync())
	check(t, m.Release())
	check(t, m.UnsafeUnmap())

	m, err = Open("magic", &tt.file[0], &tt.file[1], &tt.disk)
	if err != nil {
		t.Fatal(err)
	}
	tt.setMem(m)
	if m.id != createdID {
		t.Errorf("opened ID %x != created ID %x", m.id, createdID)
	}
	if !bytes.Equal(m.Data(), first) {
		t.Errorf("opened data %q, want %q", m.Data(), first)
	}
	if m.DiskSize() != int64(len(firstDisk)) {
		t.Errorf("opened DiskSize %d, want %d", m.DiskSize(), len(firstDisk))
	}

	// Frames written after Open carry m.id, so if Open did not restore it
	// from the files, the writes below would be stamped with a zero ID and
	// dropped (or rejected) by the next Open.
	second := []byte("written after reopen, longer than the first write")
	_, err = m.Expand(len(second))
	check(t, err)
	check(t, m.Mutate(m.Data(), second))
	secondDisk := []byte("disk data written after reopen")
	check(t, m.WriteDisk(secondDisk, 0))
	check(t, m.Sync())
	check(t, m.Release())
	check(t, m.UnsafeUnmap())

	diskClone := tt.disk.clone()
	diskClone.tester = tt // writable, for patch replay
	diskClone.isDisk = true
	m2, err := Open("magic", tt.file[0].clone(), tt.file[1].clone(), diskClone)
	if err != nil {
		t.Fatal(err)
	}
	if m2.id != createdID {
		t.Errorf("reopened ID %x != created ID %x", m2.id, createdID)
	}
	if !bytes.Equal(m2.Data(), second) {
		t.Errorf("reopened data %q, want %q", m2.Data(), second)
	}
	if m2.DiskSize() != int64(len(secondDisk)) {
		t.Errorf("reopened DiskSize %d, want %d", m2.DiskSize(), len(secondDisk))
	}
	gotDisk := make([]byte, len(secondDisk))
	check(t, m2.ReadDisk(gotDisk, 0))
	if !bytes.Equal(gotDisk, secondDisk) {
		t.Errorf("reopened disk data %q, want %q", gotDisk, secondDisk)
	}
	check(t, m2.Release())
	check(t, m2.UnsafeUnmap())
}

func TestWriteAfterRecoveryFromCorruptedFrame(t *testing.T) {
	oldMem := maxMem
	defer func() {
		maxMem = oldMem
	}()
	maxMem = 1 << 20

	fakeHeader := func(id [16]byte, seq uint64, n int) []byte {
		var hdr [frameSize]byte
		copy(hdr[frameID:], id[:])
		binary.BigEndian.PutUint64(hdr[frameSeq:], seq)
		binary.BigEndian.PutUint64(hdr[frameLen:], uint64(n))
		return hdr[:]
	}

	for _, tc := range []struct {
		name    string
		corrupt func(f *testFile, id [16]byte)
	}{
		{
			name: "bad_checksum",
			corrupt: func(f *testFile, id [16]byte) {
				f.data = append(f.data, fakeHeader(id, 1, 4)...)
				f.data = append(f.data, []byte("junk")...)
				f.data = append(f.data, make([]byte, hashSize)...)
			},
		},
		{
			name: "mismatched_id_header",
			corrupt: func(f *testFile, id [16]byte) {
				var badID [16]byte
				for i := range badID {
					badID[i] = 0xff
				}
				f.data = append(f.data, fakeHeader(badID, 1, 0)...)
			},
		},
		{
			name: "truncated_payload",
			corrupt: func(f *testFile, id [16]byte) {
				f.data = append(f.data, fakeHeader(id, 1, 100)...)
				f.data = append(f.data, make([]byte, 10)...)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tt := &tester{t: t}
			for i := range tt.file {
				tt.file[i].tester = tt
			}
			tt.disk.tester = tt
			tt.disk.isDisk = true

			m, err := Create("magic", &tt.file[0], &tt.file[1], &tt.disk)
			check(t, err)
			tt.setMem(m)
			createdID := m.id

			// Expand memory to 4096 bytes so that file write offset remains
			// well below 2*len(mem) across both writes. This prevents compaction
			// from triggering during Sync, ensuring the test verifies recovery
			// and subsequent writes within the same file generation.
			const memSize = 4096
			_, err = m.Expand(memSize)
			check(t, err)

			first := []byte("first valid write before crash")
			check(t, m.Mutate(m.Data()[:len(first)], first))
			check(t, m.Sync())
			check(t, m.Release())
			check(t, m.UnsafeUnmap())

			// Inject corruption at the end of the active file (file[0]).
			tc.corrupt(&tt.file[0], createdID)

			// Open after crash.
			m, err = Open("magic", &tt.file[0], &tt.file[1], &tt.disk)
			check(t, err)
			tt.setMem(m)
			if m.id != createdID {
				t.Errorf("opened ID %x != created ID %x", m.id, createdID)
			}
			if !bytes.Equal(m.Data()[:len(first)], first) {
				t.Fatalf("opened data %q, want %q", m.Data()[:len(first)], first)
			}

			// Write new frame after recovery.
			second := []byte("second write after recovery that must survive")
			check(t, m.Mutate(m.Data()[:len(second)], second))
			check(t, m.Sync())
			check(t, m.Release())
			check(t, m.UnsafeUnmap())

			// Reopen again and verify the second write was not lost.
			diskClone := tt.disk.clone()
			diskClone.tester = tt // writable, for patch replay
			diskClone.isDisk = true
			m2, err := Open("magic", tt.file[0].clone(), tt.file[1].clone(), diskClone)
			check(t, err)
			if m2.id != createdID {
				t.Errorf("reopened ID %x != created ID %x", m2.id, createdID)
			}
			if !bytes.Equal(m2.Data()[:len(second)], second) {
				t.Fatalf("reopened data after recovery %q, want %q", m2.Data()[:len(second)], second)
			}
			check(t, m2.Release())
			check(t, m2.UnsafeUnmap())
		})
	}
}

func randFill(b []byte) []byte {
	for i := range b {
		b[i] = byte(rand.N(256))
	}
	return b
}

type tester struct {
	t         *testing.T
	mem       *Mem
	file      [2]testFile
	disk      testFile
	valid     map[string]bool                // hashes of acceptable memory images
	validDisk map[string]map[int64][]byteSet // for each mem hash & valid disk size, valid disk bytes by offset
}

// byteSet is a bitmap of 256 bits, one per possible byte value.
type byteSet [4]uint64

func (s *byteSet) add(b byte)      { s[b/64] |= 1 << (b % 64) }
func (s *byteSet) has(b byte) bool { return s[b/64]&(1<<(b%64)) != 0 }

type testFile struct {
	tester  *tester
	data    []byte // data in file
	sync    int    // offset of last sync; writes only append
	current bool   // whether file is current
	isDisk  bool   // whether this is a disk file (not a memory file)
}

func (f *testFile) setCurrent(current bool, off int) {
	f.current = current
	f.data = f.data[:off]
}

func (f *testFile) clone() *testFile {
	return &testFile{data: bytes.Clone(f.data)}
}

// ReadAt reads from the test file.
func (f *testFile) ReadAt(data []byte, off int64) (int, error) {
	if off < 0 || off >= int64(len(f.data)) {
		return 0, io.EOF
	}
	n := copy(data, f.data[off:])
	if n < len(data) {
		return n, io.ErrUnexpectedEOF
	}
	return n, nil
}

// WriteAt writes to the test file.
func (f *testFile) WriteAt(data []byte, off int64) (int, error) {
	if f.tester == nil {
		panic("write to read-only file")
	}

	// Writes to the current file should only ever append;
	// not overwriting is part of our reliability story.
	// Writes to the next file can be scattered, because
	// we are writing the tree interleaved with new patches.
	if f.current && off != int64(len(f.data)) {
		return 0, fmt.Errorf("non-appending write\n\n%s", debug.Stack())
	}
	if off > int64(len(f.data)) {
		// Fill hole in file.
		f.data = append(f.data, make([]byte, int(off)-len(f.data))...)
	}
	f.tester.t.Logf("%s write %#x+%#x = %#x", f.name(), off, len(data), off+int64(len(data)))
	n := copy(f.data[off:], data)
	f.data = append(f.data, data[n:]...)

	// Try corrupting the writes and see what happens.
	// Only test memory files; disk file integrity doesn't affect recovery.
	if !f.isDisk {
		f.tester.try(f)
	}

	return len(data), nil
}

// Close closes the test file.
func (f *testFile) Close() error {
	return nil
}

func (f *testFile) name() string {
	if f.tester == nil {
		return "???"
	}
	if f == &f.tester.file[0] {
		return "file0"
	}
	if f == &f.tester.file[1] {
		return "file1"
	}
	return "disk"
}

// Sync syncs the test file.
// After Sync, bytes before the current offset cannot be lost or corrupted.
func (f *testFile) Sync() error {
	if f.tester == nil {
		return nil
	}

	f.sync = len(f.data)
	f.tester.t.Logf("%s sync at %#x", f.name(), f.sync)
	if !f.isDisk {
		f.tester.try(f)
	}
	return nil
}

func (tt *tester) setMem(mem *Mem) {
	tt.mem = mem
	mem.syncHook = tt.syncHook
	mem.mutateHook = tt.markOK
	if tt.valid == nil {
		tt.valid = make(map[string]bool)
	}
	if tt.validDisk == nil {
		tt.validDisk = make(map[string]map[int64][]byteSet)
	}
	tt.markOK()
}

func (tt *tester) markOK() {
	tt.t.Helper()
	h := tt.mem.hash()
	tt.t.Logf("ok %s", h)
	tt.valid[h] = true

	// Track valid disk sizes and byte values for this memory state.
	//
	// When recovery restores memory image h, patch replay resets the disk
	// bytes written up through h to their values as of h. But bytes written
	// only by later (discarded) transactions may still survive on disk,
	// because physical disk writes are never undone. So the bytes valid for
	// (h, size) are the bytes as of (h, size), plus the bytes from every state
	// that follows it up to the next sync.
	//
	// We build this incrementally: at each state we OR the current disk bytes
	// into the byte sets of every (h, size) pair seen since the last sync.
	if tt.validDisk[h] == nil {
		tt.validDisk[h] = make(map[int64][]byteSet)
	}
	size := tt.mem.DiskSize()
	if _, ok := tt.validDisk[h][size]; !ok {
		tt.validDisk[h][size] = make([]byteSet, size)
	}

	if tt.mem.disk != nil && size > 0 {
		// Read logical disk content via ReadDisk so bytes still pending in
		// m.diskBuf (which recovery replays from the patch log) are recorded.
		data := make([]byte, size)
		tt.mem.ReadDisk(data, 0)

		for _, sizes := range tt.validDisk {
			for s, vd := range sizes {
				for i := int64(0); i < s && i < size; i++ {
					vd[i].add(data[i])
				}
			}
		}
	}
}

func (tt *tester) syncHook() {
	clear(tt.valid) // older snapshots no longer acceptable
	clear(tt.validDisk)
	tt.markOK()
}

// try tries reopening the files with various i/o problems.
func (tt *tester) try(f *testFile) {
	if tt.mem == nil {
		// Initial tree not created yet.
		return
	}

	tt.reopen("as written")

	// Test file truncated to last sync.
	whole := f.data
	f.data = whole[:f.sync]
	tt.reopen("truncated to last sync at %#x", f.sync)

	// Test file truncated past the sync point.
	if n := len(whole) - f.sync; n >= 2 {
		for range 5 {
			pos := f.sync + 1 + rand.N(n-1)
			f.data = whole[:pos]
			tt.reopen("truncated to %#x", pos)
		}
	}

	// Test file with correct length but corrupt data past the sync point.
	f.data = whole
	if len(f.data) > f.sync {
		for range 5 {
			pos := f.sync + rand.N(len(f.data)-f.sync)
			f.data[pos] ^= 1
			tt.reopen("corrupted at %#x", pos)
			f.data[pos] ^= 1
		}
	}

	// Test file with write actually succeeding.
	tt.reopen("as written")
}

func (tt *tester) reopen(format string, args ...any) {
	kind := fmt.Sprintf(format, args...)
	diskClone := tt.disk.clone()
	diskClone.tester = tt // writable, for patch replay
	diskClone.isDisk = true
	mem, err := Open("magic", tt.file[0].clone(), tt.file[1].clone(), diskClone)
	if err != nil {
		tt.t.Fatalf("reopen: %s: %v\n\n%s", kind, err, hex.Dump(tt.file[0].data))
	}
	h := mem.hash()
	if !tt.valid[h] {
		tt.t.Fatalf("reopen (%d %d): %s: invalid hash %v want %v\n\n%s\n\n%s\n\n%s", len(tt.file[0].data), len(tt.file[1].data), kind, h, tt.valid, debug.Stack(), hex.Dump(tt.mem.mem), hex.Dump(mem.mem))
	}

	// Check disk size and bytes are valid for this recovered memory image.
	vd, ok := tt.validDisk[h][mem.diskSize]
	if !ok {
		var validSizes []int64
		for s := range tt.validDisk[h] {
			validSizes = append(validSizes, s)
		}
		tt.t.Fatalf("reopen (%d %d): %s: invalid diskSize %d for hash %s, want one of %v", len(tt.file[0].data), len(tt.file[1].data), kind, mem.diskSize, h, validSizes)
	}

	if mem.diskSize > 0 {
		data := make([]byte, mem.diskSize)
		mem.disk.ReadAt(data, mem.diskOff)
		for i, b := range data {
			if !vd[i].has(b) {
				tt.t.Fatalf("reopen (%d %d): %s: invalid disk byte %#x at offset %d (hash %s, diskSize %d)", len(tt.file[0].data), len(tt.file[1].data), kind, b, i, h, mem.diskSize)
			}
		}
	}

	// Check that the writer resumes exactly at the end of the last
	// readable frame. Recovery stops at the first frame it cannot read,
	// and new frames must overwrite that frame rather than be appended
	// after it, where a later Open would never see them.
	if end := frameEnd(mem.magic, mem.current.file); end != mem.current.off {
		tt.t.Fatalf("reopen (%d %d): %s: frames end at %#x but writer is at %#x\n\n%s\n\n%s", len(tt.file[0].data), len(tt.file[1].data), kind, end, mem.current.off, debug.Stack(), hex.Dump(mem.current.file.(*testFile).data))
	}
	check(tt.t, mem.Release())
	check(tt.t, mem.UnsafeUnmap())
}

// frameEnd returns the offset in file just past the last frame
// that a reader can read, having read the memory image frame
// and then patch frames until one cannot be read.
func frameEnd(magic string, file File) int64 {
	r := &reader{file: file, hash: sha256.New(), off: int64(len(magic))}
	var err error
	r.id, r.seq, r.memLen, err = r.readFrameHeader()
	if err != nil {
		return int64(len(magic))
	}
	r.off = int64(len(magic))
	buf := make([]byte, max(r.memLen, maxPatch))
	end := r.off
	for {
		if _, err := r.readFrame(buf); err != nil {
			return end
		}
		end = r.off
	}
}

func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type countingFile struct {
	File
	writes int
	err    error
}

func (c *countingFile) WriteAt(b []byte, off int64) (int, error) {
	c.writes++
	if c.err != nil {
		return 0, c.err
	}
	return c.File.WriteAt(b, off)
}

func openDiskFiles(tb testing.TB, dir string, flag int) (*os.File, *os.File, *os.File) {
	tb.Helper()
	f1, err := os.OpenFile(filepath.Join(dir, "tree1"), flag, 0o666)
	check(tb, err)
	f2, err := os.OpenFile(filepath.Join(dir, "tree2"), flag, 0o666)
	if err != nil {
		f1.Close()
		tb.Fatal(err)
	}
	disk, err := os.OpenFile(filepath.Join(dir, "disk"), flag, 0o666)
	if err != nil {
		f1.Close()
		f2.Close()
		tb.Fatal(err)
	}
	return f1, f2, disk
}

func TestDiskWriteAndReplayCoalescing(t *testing.T) {
	skipIfRaceDarwin(t)
	oldMem := SetMaxMem(64 << 20)
	defer SetMaxMem(oldMem)

	dir := t.TempDir()
	f1, f2, diskFile := openDiskFiles(t, dir, os.O_RDWR|os.O_CREATE|os.O_EXCL)
	disk := &countingFile{File: diskFile}
	m, err := Create("magic", f1, f2, disk)
	check(t, err)
	// Keep len(m.mem) > 2x patch bytes so Sync does not compact away disk patches.
	_, err = m.Expand(1 << 20)
	check(t, err)
	disk.writes = 0

	var shadow []byte
	r := rand.New(rand.NewPCG(11, 22))

	verifyReads := func(stage string) {
		t.Helper()
		if len(shadow) == 0 {
			return
		}
		for range 32 {
			off := int64(r.IntN(len(shadow)))
			n := 1 + r.IntN(len(shadow)-int(off))
			got := make([]byte, n)
			if err := m.ReadDisk(got, off); err != nil {
				t.Fatalf("%s: ReadDisk(off=%d, len=%d): %v", stage, off, n, err)
			}
			if !bytes.Equal(got, shadow[off:off+int64(n)]) {
				t.Fatalf("%s: ReadDisk mismatch at off=%d len=%d", stage, off, n)
			}
		}
		got := make([]byte, len(shadow))
		check(t, m.ReadDisk(got, 0))
		if !bytes.Equal(got, shadow) {
			t.Fatalf("%s: full ReadDisk mismatch", stage)
		}
	}

	// Append 4,000 small records (~180 KiB -> ~3 buffer flushes instead of 4,000 writes).
	for i := range 4000 {
		rec := make([]byte, 1+r.IntN(90))
		for j := range rec {
			rec[j] = byte(i + j)
		}
		check(t, m.WriteDisk(rec, m.DiskSize()))
		shadow = append(shadow, rec...)
		if i%97 == 0 {
			verifyReads("during appends")
		}
	}
	if disk.writes > 10 {
		t.Fatalf("expected coalesced append writes <= 10, got %d", disk.writes)
	}
	verifyReads("after appends")

	// Interleave contiguous appends with non-overlapping pre-buffer overwrites
	// and verify the overwrites do not flush pending appends.
	disk.writes = 0
	for i := range 50 {
		app := bytes.Repeat([]byte{byte('a' + i%26)}, 10)
		check(t, m.WriteDisk(app, m.DiskSize()))
		shadow = append(shadow, app...)

		ov := bytes.Repeat([]byte{byte(i)}, 8)
		check(t, m.WriteDisk(ov, int64(i*8)))
		copy(shadow[i*8:], ov)
	}
	if disk.writes != 50 {
		t.Fatalf("interleaved pre-buffer overwrites caused %d disk writes, want 50", disk.writes)
	}
	verifyReads("after interleaved overwrites")

	// Also overwrite inside the pending tail buffer (zero disk writes).
	disk.writes = 0
	tailOff := m.DiskSize() - 16
	tailOv := bytes.Repeat([]byte{0xC0}, 12)
	check(t, m.WriteDisk(tailOv, tailOff))
	copy(shadow[tailOff:], tailOv)
	if disk.writes != 0 {
		t.Fatalf("in-buffer overwrite caused %d disk writes, want 0", disk.writes)
	}
	verifyReads("after in-buffer overwrite")

	check(t, m.Sync())
	verifyReads("after Sync")
	check(t, m.Release())
	check(t, m.UnsafeUnmap())
	_ = f1.Close()
	_ = f2.Close()
	_ = diskFile.Close()

	// Reopen and verify that patch replay coalesces the appends too.
	f1, f2, diskFile = openDiskFiles(t, dir, os.O_RDWR)
	defer f1.Close()
	defer f2.Close()
	defer diskFile.Close()
	disk = &countingFile{File: diskFile}

	m2, err := Open("magic", f1, f2, disk)
	check(t, err)
	defer func() {
		check(t, m2.Release())
		check(t, m2.UnsafeUnmap())
	}()

	// ~3-4 coalesced append flushes + 50 pre-buffer overwrites << 4,101 unbuffered writes.
	if disk.writes == 0 || disk.writes > 70 {
		t.Fatalf("expected replay disk WriteAt calls in [1, 70], got %d", disk.writes)
	}
	if m2.DiskSize() != int64(len(shadow)) {
		t.Fatalf("after reopen DiskSize = %d, want %d", m2.DiskSize(), len(shadow))
	}
	got := make([]byte, len(shadow))
	check(t, m2.ReadDisk(got, 0))
	if !bytes.Equal(got, shadow) {
		t.Fatal("content mismatch after reopen")
	}
}

func TestDiskWriteEdgeCases(t *testing.T) {
	skipIfRaceDarwin(t)
	oldMem := SetMaxMem(64 << 20)
	defer SetMaxMem(oldMem)

	dir := t.TempDir()
	f1, f2, diskFile := openDiskFiles(t, dir, os.O_RDWR|os.O_CREATE|os.O_EXCL)
	defer f1.Close()
	defer f2.Close()
	defer diskFile.Close()
	disk := &countingFile{File: diskFile}

	m, err := Create("magic", f1, f2, disk)
	check(t, err)
	defer func() {
		_ = m.Release()
		_ = m.UnsafeUnmap()
	}()

	assertDisk := func(stage string, want []byte) {
		t.Helper()
		if m.DiskSize() != int64(len(want)) {
			t.Fatalf("%s: DiskSize = %d, want %d", stage, m.DiskSize(), len(want))
		}
		got := make([]byte, len(want))
		check(t, m.ReadDisk(got, 0))
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: disk content mismatch", stage)
		}
	}

	// 1. Gap write with empty diskBuf (after Sync).
	head := bytes.Repeat([]byte{'A'}, 100)
	check(t, m.WriteDisk(head, 0))
	check(t, m.Sync())

	tail := bytes.Repeat([]byte{'B'}, 20)
	check(t, m.WriteDisk(tail, 200))
	want := make([]byte, 220)
	copy(want[:100], head)
	copy(want[200:], tail)
	assertDisk("gap write after sync", want)

	// 2. Gap write while diskBuf is non-empty.
	bufTail := bytes.Repeat([]byte{'C'}, 40)
	check(t, m.WriteDisk(bufTail, m.DiskSize()))
	want = append(want, bufTail...)

	afterGap := bytes.Repeat([]byte{'D'}, 16)
	check(t, m.WriteDisk(afterGap, 300))
	want = append(want, make([]byte, 300-len(want))...)
	want = append(want, afterGap...)
	assertDisk("gap write with non-empty diskBuf", want)

	// 3. Overwrite straddling bufOff (flushed prefix + buffered tail).
	more := bytes.Repeat([]byte{'E'}, 40)
	check(t, m.WriteDisk(more, m.DiskSize()))
	want = append(want, more...)

	straddle := bytes.Repeat([]byte{'F'}, 20)
	check(t, m.WriteDisk(straddle, 306))
	copy(want[306:326], straddle)
	assertDisk("straddling overwrite", want)

	// 4. Overwrite starting inside diskBuf and extending past DiskSize.
	more2 := bytes.Repeat([]byte{'G'}, 30)
	check(t, m.WriteDisk(more2, m.DiskSize()))
	want = append(want, more2...)

	extOff := m.DiskSize() - 10
	extData := bytes.Repeat([]byte{'H'}, 25)
	check(t, m.WriteDisk(extData, extOff))
	want = append(want[:extOff], extData...)
	assertDisk("in-buffer overwrite extending past DiskSize", want)

	// 5. Large contiguous append (>= maxDiskBuf) while diskBuf is non-empty.
	small := bytes.Repeat([]byte{'K'}, 16)
	check(t, m.WriteDisk(small, m.DiskSize()))
	want = append(want, small...)
	large := bytes.Repeat([]byte{'L'}, maxDiskBuf+128)
	check(t, m.WriteDisk(large, m.DiskSize()))
	want = append(want, large...)
	assertDisk("large contiguous append", want)

	// 6. Invalid offsets rejected without poisoning m or corrupting header.
	check(t, m.WriteDisk([]byte("tail"), m.DiskSize()))
	want = append(want, []byte("tail")...)
	if err := m.WriteDisk([]byte("neg"), -1); err == nil {
		t.Fatal("WriteDisk(off=-1) succeeded, want error")
	}
	if err := m.WriteDisk([]byte("ovf"), math.MaxInt64); err == nil {
		t.Fatal("WriteDisk(off=MaxInt64) succeeded, want error")
	}
	if err := m.WriteDisk([]byte("ovf2"), math.MaxInt64-m.diskOff); err == nil {
		t.Fatal("WriteDisk(off=MaxInt64-diskOff) succeeded, want error")
	}
	assertDisk("after rejected WriteDisk calls", want)

	// 7. WriteAt error inside flushDiskBuf seals m cleanly through Release.
	diskErr := errors.New("injected disk write error")
	disk.err = diskErr
	if err := m.Sync(); !errors.Is(err, diskErr) {
		t.Fatalf("Sync after injected disk error = %v, want %v", err, diskErr)
	}
	if err := m.Release(); !errors.Is(err, diskErr) {
		t.Fatalf("Release after injected disk error = %v, want %v", err, diskErr)
	}
}

func TestWriteDiskNoDiskFile(t *testing.T) {
	skipIfRaceDarwin(t)
	oldMem := SetMaxMem(64 << 20)
	defer SetMaxMem(oldMem)

	var f [2]testFile
	tt := &tester{t: t}
	f[0].tester = tt
	f[1].tester = tt

	m, err := Create("magic", &f[0], &f[1], nil)
	check(t, err)
	defer func() {
		check(t, m.Release())
		check(t, m.UnsafeUnmap())
	}()

	if err := m.WriteDisk([]byte("hello"), 0); err == nil {
		t.Fatal("WriteDisk with nil disk succeeded, want error")
	}
	check(t, m.Sync())

	// Also verify Open rejects a disk patch when disk == nil.
	var df [2]testFile
	var d testFile
	d.isDisk = true
	df[0].tester = tt
	df[1].tester = tt
	d.tester = tt
	mDisk, err := Create("magic", &df[0], &df[1], &d)
	check(t, err)
	_, err = mDisk.Expand(4096)
	check(t, err)
	check(t, mDisk.WriteDisk([]byte("payload"), 0))
	check(t, mDisk.Sync())
	check(t, mDisk.Release())
	check(t, mDisk.UnsafeUnmap())

	if _, err := Open("magic", df[0].clone(), df[1].clone(), nil); !errors.Is(err, errCorrupt) {
		t.Fatalf("Open(disk=nil) on file with disk patches = %v, want errCorrupt", err)
	}
}

func BenchmarkDiskWriteAndReplay(b *testing.B) {
	skipIfRaceDarwin(b)
	oldMem := SetMaxMem(64 << 20)
	defer SetMaxMem(oldMem)

	const numRecs = 10_000
	rec := bytes.Repeat([]byte{'x'}, 60)

	b.Run("Write_10K", func(b *testing.B) {
		dir := b.TempDir()
		b.ReportAllocs()
		for b.Loop() {
			b.StopTimer()
			f1, f2, disk := openDiskFiles(b, dir, os.O_RDWR|os.O_CREATE|os.O_TRUNC)
			m, err := Create("magic", f1, f2, disk)
			check(b, err)
			// Touch m.mem so Release/UnsafeUnmap unmaps the reserved span each iteration.
			_, err = m.Expand(1)
			check(b, err)
			b.StartTimer()

			for range numRecs {
				check(b, m.WriteDisk(rec, m.DiskSize()))
			}
			check(b, m.Sync())

			b.StopTimer()
			_ = m.Release()
			_ = m.UnsafeUnmap()
			_ = f1.Close()
			_ = f2.Close()
			_ = disk.Close()
			b.StartTimer()
		}
	})

	b.Run("OpenReplay_10K", func(b *testing.B) {
		dir := b.TempDir()
		f1, f2, diskFile := openDiskFiles(b, dir, os.O_RDWR|os.O_CREATE|os.O_EXCL)
		m, err := Create("magic", f1, f2, diskFile)
		check(b, err)
		// Keep len(m.mem) > 2x patch bytes so Sync does not compact away disk patches.
		_, err = m.Expand(2 << 20)
		check(b, err)
		for range numRecs {
			check(b, m.WriteDisk(rec, m.DiskSize()))
		}
		check(b, m.Sync())
		_ = m.Release()
		_ = m.UnsafeUnmap()
		_ = f1.Close()
		_ = f2.Close()
		_ = diskFile.Close()

		b.ReportAllocs()
		for b.Loop() {
			b.StopTimer()
			f1, f2, diskFile := openDiskFiles(b, dir, os.O_RDWR)
			disk := &countingFile{File: diskFile}
			b.StartTimer()

			m2, err := Open("magic", f1, f2, disk)
			check(b, err)
			if disk.writes == 0 {
				b.Fatal("expected disk patches to be replayed, got 0 WriteAt calls")
			}

			b.StopTimer()
			_ = m2.Release()
			_ = m2.UnsafeUnmap()
			_ = f1.Close()
			_ = f2.Close()
			_ = diskFile.Close()
			b.StartTimer()
		}
	})
}
