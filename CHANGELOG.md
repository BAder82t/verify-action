# Changelog

The release workflow copies the section for a version into its release notes.

## v0.3.0

**Behaviour change: a check that was green can turn red after you upgrade.**

The default of `fail-on` is now `ERROR`. It was `FAIL`.

- **What changes:** a run that ends in `ERROR` or `REFUSED` now fails the check. Until v0.2.4 it passed with a
  warning, so a run that verified nothing could show a green check.
- **Who is affected:** workflows that do not set `fail-on`, or set it to an empty value. If you set `fail-on: FAIL`
  or `fail-on: ERROR` yourself, nothing changes.
- **What to expect:** `ERROR` can also come from a problem on our side, not in your library. The job summary shows
  the verdict, and the reason when the service gives one. If the check is required on your branch, such a run now
  blocks merging until a new run passes.
- **To keep the old behaviour:** set `fail-on` in your workflow. A green check then does not mean that anything was
  verified.

  ```yaml
        with:
          token: ${{ secrets.VBV_TOKEN }}
          fail-on: FAIL
  ```

`PASS`, `FAIL`, timeouts, rejected tokens and API errors behave as before. Workflows pinned to an earlier commit are
not affected until you change the pin.
