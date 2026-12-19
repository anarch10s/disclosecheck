# disclosecheck

Check your own security.txt before deploying it. It catches a missing
contact, a missing expiry and an expiry that has already passed.

```console
$ python disclosecheck.py example.txt --now 2030-01-01T00:00:00Z
security.txt: baseline checks passed
```

The baseline follows the [Contact](https://www.rfc-editor.org/rfc/rfc9116.html#name-contact)
and [Expires](https://www.rfc-editor.org/rfc/rfc9116.html#name-expires) fields
of RFC 9116. Repeat Contact to list routes in order. The supported contact
forms are HTTPS, single-address mailto and global tel. The file must be
unsigned UTF-8, up to 32 KiB. Timestamps require an offset or Z.

This is a local lint, not a full conformance check. It does not fetch URLs,
verify signatures, or confirm that a site serves the file in the right place.
Exit codes: 0 passed, 1 failed checks, 2 unreadable input or usage error.

Python 3.10+, no dependencies. Run `python -m unittest -v` to test.
