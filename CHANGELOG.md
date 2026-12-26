# Changelog

The release workflow copies the section for a version into its release notes.

## v0.3.0

**Behaviour changes: a check that was green can turn red after you upgrade, and scan time limits under 10 minutes are
refused.**

### `fail-on` now defaults to `ERROR`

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

### `job-timeout-seconds` must be at least 600

The minimum was 60. The service now refuses any limit under 600 seconds, because a scan given so little time usually
ends without a result.

- **Who is affected:** workflows that set `job-timeout-seconds` below 600. The check fails before anything is sent, and
  the message gives the allowed range.
- **What to do:** set it to a value from 600 to 3600, or remove it to use the service default. The service refuses
  shorter limits from earlier versions of this Action too, so staying on an old pin does not avoid this.

### The reason for an `ERROR` is shown

When a scan stops before it finishes, the log and the job summary now show the reason the service gives, for example
that it reached its time limit. `result.json` carries it as `error_reason`, with a `code` and a `message`. A scan that
finishes with the verdict `ERROR`, for example because your library did not build, has no such reason: see its report.
