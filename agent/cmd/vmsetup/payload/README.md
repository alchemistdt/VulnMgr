`build.ps1` puts the gzip-compressed agent builds here before compiling `vmagent-setup.exe`:

- `vmagent-windows-amd64.exe.gz`
- `vmagent-legacy-windows-amd64.exe.gz`
- `vmagent-legacy-windows-386.exe.gz`

They are build output (git-ignored). Compression also hides their config-slot markers, so the
server only ever finds and stamps the installer's own slot.
