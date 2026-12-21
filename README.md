# Security advisories

Vulnerabilities I found and reported to the affected projects. Each one was disclosed to the maintainer first and published after a fix was released, or after the maintainer fixed it and closed the report without publishing an advisory.

| Date | Product | Issue | CWE | CVSS 3.1 | Fixed in |
|---|---|---|---|---|---|
| 2026-12-15 | Flicket | [Any authenticated user can delete any ticket post](2026-flicket-delete-post-missing-authorization.md) | CWE-862 | 8.1 | 0.4.0 |
| 2026-12-15 | Dolibarr ERP CRM | [Argument injection in the pdftotext/docling converter](2026-dolibarr-doldoctotext-argument-injection.md) | CWE-88 | 5.0 | 24.0.3 |
| 2026-12-15 | NEMO | [Any user can reply to any staff assistance request and receive its later replies](2026-nemo-staff-assistance-reply-missing-authorization.md) | CWE-862 | 5.4 | commit 4741847 (no release yet) |
| 2026-12-15 | NEMO | [Adjustment request form lets any user read other users' requests and charges and file adjustments on them](2026-nemo-adjustment-request-idor.md) | CWE-639 | 5.4 | commit d9b8fea (no release yet) |
| 2026-12-15 | NEMO | [Access request edit form discloses other users' temporary physical access requests](2026-nemo-access-request-idor.md) | CWE-639 | 4.3 | commit 8eadb22 (no release yet) |
| 2026-12-15 | NEMO | [Usage data history ignores the settings that hide run data and project names from regular users](2026-nemo-usage-data-history-hidden-data.md) | CWE-863 | 4.3 | commit b15df36 (no release yet) |
| 2026-12-15 | NEMO | [Staff-only protected media files can be downloaded by any user through non-normalized paths](2026-nemo-protected-media-path-equivalence.md) | CWE-41 | 3.1 | commit 317a27b (no release yet) |
| 2026-12-15 | EcclesiaCRM | [Any user can share another user's calendar with themselves, read and edit its events, or delete it, through the calendar API](2026-ecclesiacrm-calendar-api-idor.md) | CWE-639 | 8.1 | commit dc30215 (no release yet) |
| 2026-12-19 | openDCIM | [Upload endpoint lets any user with write access delete arbitrary files on the server](2026-opendcim-uploadifive-path-traversal-file-deletion.md) | CWE-22 | 6.5 | commit ecbd3a0 (no release yet) |
| 2026-12-19 | openDCIM | [REST API lets any read-only user delete a device's power port and its connection](2026-opendcim-powerport-delete-missing-authorization.md) | CWE-862 | 5.4 | commit 718e6d6 (no release yet) |
| 2026-12-21 | kodbox | [get_filesize() runs file names through the shell on 32-bit PHP builds](2026-kodbox-get-filesize-command-injection.md) | CWE-78 | 7.5 | not fixed |
| 2026-12-21 | KodExplorer | [app/getUrlTitle fetches any URL for any logged-in user](2026-kodexplorer-geturltitle-ssrf.md) | CWE-918 | 4.3 | not fixed |
| 2026-12-21 | KodExplorer | [get_filesize() runs file names through the shell on 32-bit PHP builds](2026-kodexplorer-get-filesize-command-injection.md) | CWE-78 | 7.5 | not fixed |
