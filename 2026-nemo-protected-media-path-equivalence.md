# (CWE-41) Staff-only protected media files can be downloaded by any user through non-normalized paths

**Product:** NEMO (https://github.com/usnistgov/NEMO)
**Affected versions:** >= 4.6.0, <= 8.2.1
**Fixed:** commit 317a27bc2e (2026-12-04, "fixed issues with protected path accessible by regular users in certain cases") on the 8.3.0.dev branch; no release with the fix at the time of publication
**CWE:** Improper Resolution of Path Equivalence (CWE-41)
**CVSS 3.1:** 3.1 (AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N)
**Credit:** Nathan Lima (M4ru-0x03)

## Summary

NEMO stores staff-only uploads, such as the documents attached to staff knowledge base items, under `MEDIA_ROOT/protected/` and restricts them to staff in two places: the `media_protected` route (`^media/protected/(?P<path>.*)$`, wrapped in `any_staff_required`) and `MediaAPIView`, which returns 403 when the requested path starts with `protected`. Both checks compare the path as it was written in the URL, while the code that opens the file normalizes it. A regular user can therefore download any protected file whose path they know by writing the path differently: `/media//protected/...`, `/media/./protected/...` and `/media/%2e/protected/...` skip the `media_protected` route and are served by the generic `media` route, and `/api/media/./protected/...`, `/api/media/x/../protected/...` or the double encoded `/api/media/.%252Fprotected%252F...` pass the `startswith` check in `MediaAPIView`.

## Details

`NEMO/urls.py:627` to `:638` define two routes for media files:

```python
re_path(r"^media/" + MEDIA_PROTECTED + "/(?P<path>.*)$", any_staff_required(xframe_options_sameorigin(serve)),
        {"document_root": os.path.join(settings.MEDIA_ROOT, MEDIA_PROTECTED)}, name="media_protected"),
re_path(r"^media/(?P<path>.*)$", login_required(xframe_options_sameorigin(serve)),
        {"document_root": settings.MEDIA_ROOT}, name="media"),
```

The staff restriction only applies when the URL literally starts with `media/protected/`. For `/media//protected/x`, `/media/./protected/x` or `/media/%2e/protected/x` (Django decodes `%2e` before routing) the first pattern does not match, the second one does, and `django.views.static.serve` normalizes the path (`posixpath.normpath(path).lstrip("/")`) and serves `MEDIA_ROOT/protected/x` to any logged in user.

`NEMO/views/api.py:1275` (`MediaAPIView.get`) decodes the path a second time (`clean_path = unquote(path)`, line 1279) and checks `if clean_path.startswith(MEDIA_PROTECTED) and not user.is_any_part_of_staff` (line 1281). It then calls `default_storage.exists(clean_path)` and `default_storage.open(clean_path)` (lines 1283 and 1290). `FileSystemStorage` resolves `./`, `../` and duplicate slashes inside `MEDIA_ROOT`, so `./protected/x` or `x/../protected/x` open the protected file while not starting with `protected`. Because of the extra `unquote`, `.%252Fprotected%252Fx` reaches the view as `.%2Fprotected%2Fx` and becomes `./protected/x` only after the check, so this form does not depend on how a reverse proxy in front of NEMO treats dot segments or slashes.

`StaffKnowledgeBaseItemDocuments.get_filename_upload` (`NEMO/models.py:5865`) stores files as `protected/knowledge_base/<slugified item name>/<filename>`, and `is_allowed` returns `user.is_any_part_of_staff`.

## Proof of concept

Reproduced on a local Docker build of NEMO 8.2.1 (commit aa5ac6e, `Dockerfile.splash_pad` demo data, served by `runserver`). A staff knowledge base item "Staff SOP" has the document `protected/knowledge_base/staff-sop/door-codes.pdf`. The attacker is `tech`, a regular user with no staff role; `captain` is staff.

1. Control: `GET /media/protected/knowledge_base/staff-sop/door-codes.pdf` as `tech` redirects to the login page and `GET /api/media/protected/...` returns 403. `captain` gets the file on both.
2. As `tech`, each of the following returns HTTP 200 with the file content:

```
[F] tech GET /api/media/.%252Fprotected%252Fknowledge_base%252Fstaff-sop%252Fdoor-codes.pdf -> HTTP 200 ''; secret: True
[F] tech GET /api/media/.%2Fprotected%2Fknowledge_base%2Fstaff-sop%2Fdoor-codes.pdf -> HTTP 200 ''; secret: True
[F] tech GET /api/media/./protected/knowledge_base/staff-sop/door-codes.pdf -> HTTP 200 ''; secret: True
[F] tech GET /api/media/x/../protected/knowledge_base/staff-sop/door-codes.pdf -> HTTP 200 ''; secret: True
[F] tech GET /media//protected/knowledge_base/staff-sop/door-codes.pdf -> HTTP 200 ''; secret: True
[F] tech GET /media/./protected/knowledge_base/staff-sop/door-codes.pdf -> HTTP 200 ''; secret: True
[F] tech GET /media/%2e/protected/knowledge_base/staff-sop/door-codes.pdf -> HTTP 200 ''; secret: True
```

The PoC sends the paths exactly as written (`http.client`), since browsers and most HTTP libraries normalize dot segments before sending. With the patch we proposed to the maintainer all seven return 403 or 404, while regular media files are still served to users and protected files are still served to staff through every form.

## Impact

Any authenticated user who knows or guesses the path of a protected file can download it, which defeats the staff-only restriction that NEMO applies to `media/protected/`. The paths are predictable (item name slug and original file name) but not listed to regular users, so the attacker needs to know or guess them, for example from a link shared by staff or a common document name.

CVSS 3.1: 3.1 (Low), `CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N`.

## Fix

Fixed upstream in commit 317a27bc2e (branch 8.3.0.dev). Users should upgrade to the first release that includes it.

## Timeline

- 2026-12-04: reported privately to the maintainer through GitHub Security Advisory GHSA-767v-grwp-9whp.
- 2026-12-04: fix committed upstream (317a27bc2e).
- 2026-12-04: the maintainer closed the advisory as fixed without publishing it, so no CVE was requested through GitHub.
- 2026-12-15: advisory published and CVE requested from VulDB.
