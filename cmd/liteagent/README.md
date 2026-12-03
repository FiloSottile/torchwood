# liteagent

liteagent is a minimal ssh-agent that serves private keys loaded from files.
It is interoperable as other ssh-agents over the standard protocols, and
like other ssh-agents it keeps the private keys out of other process.

liteagent supports a wide variety of key formats, thanks to the x/crypto packages.
In particular, it supports ML-DSA-44 keys, serving them as `ssh-mldsa-44`.

To install it, use `go install`.

```
# from anywhere
go install filippo.io/torchwood/cmd/liteagent@latest

# from within a source tree
go install filippo.io/torchwood/cmd/liteagent
```

    -key-file string
            path to a PEM private key file, PKCS#8 or OpenSSH format (can be repeated)
    -listen string
            path of the unix socket to serve the ssh-agent protocol on (default "litewitness.sock")

ML-DSA-44 keys must be in the seed-only PKCS#8 format.
`witnessctl gen-witness-key` can be used to produce these files.
Other tools should also work: for example, OpenSSL 3.5 can generate ML-DSA-44 keys,
though writes both the seed and the expanded key by default, and so some conversion
is necessary: `openssl pkey -provparam ml-dsa.output_formats=seed-only`.
Any other key type that `golang.org/x/crypto/ssh` parses is served too,
including existing OpenSSH-format key files.

liteagent logs the SSH fingerprint of each loaded key at startup.
(This is the value you'll want for the litewitness `-key` flag.)

```
witnessctl gen-witness-key -name example.com/foo -key-file litewitness.pem
liteagent -listen litewitness.sock -key-file litewitness.pem
```

Other options for ssh-agent programs that support ML-DSA-44 are also available.
For example, [sigsum-agent](https://git.glasklar.is/sigsum/core/key-mgmt) also
serves ML-DSA-44 keys as `ssh-mldsa-44`, and thus works with interchangably with
liteagent in terms of ssh-agent behavior. (However, they have different file formats.)
