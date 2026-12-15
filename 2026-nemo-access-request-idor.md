# (CWE-639) Access request edit form discloses other users' temporary physical access requests

**Product:** NEMO (https://github.com/usnistgov/NEMO)
**Affected versions:** >= 3.14.0, <= 8.2.1
**Fixed:** commit 8eadb220ea (2026-12-05, "fixed permissions not checked when using direct link for access request") on the 8.3.0.dev branch; no release with the fix at the time of publication
**CWE:** Authorization Bypass Through User-Controlled Key (CWE-639)
**CVSS 3.1:** 4.3 (AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N)
**Credit:** Nathan Lima (M4ru-0x03)

## Summary

NEMO limits who can see a temporary physical access request: the list view shows a regular user only the requests they created or are listed on as a buddy, and a reviewer only the requests they can review. The edit form at `GET /edit_access_request/<id>/` does not apply that rule. Any authenticated user can request it for any id (ids are sequential) and gets HTTP 200 with the other user's request filled in: the area (physical access level), the start and end times, the buddies and the description. The creator/reviewer check in `create_access_request` exists, but only on the POST branch.

## Details

`NEMO/views/access_requests.py:90` (`create_access_request`) serves both `create_access_request/` and `edit_access_request/<int:request_id>/`.

- Line 93 loads `TemporaryPhysicalAccessRequest.objects.get(id=request_id)` with no filter on the user.
- The only authorization on an existing request is at lines 111 to 112 (`if access_request.creator != user and not user in access_request.reviewers(): errors.append("You are not allowed to edit this request.")`), inside `if request.method == "POST":` (line 102).
- On GET, line 159 builds `TemporaryPhysicalAccessRequestForm(instance=access_request)` and line 161 renders it.

The sibling list view `access_requests` (line 45) applies the visibility rule: for users who are neither reviewers nor facility staff, `physical_access_requests = my_requests` (line 61), where `my_requests` is the requests created by the user or naming them in `other_users` (lines 55 to 56); reviewers only keep the requests where they are creator, other user or reviewer (lines 62 to 68).

The view only needs `login_required`. There is no feature toggle for access requests.

## Proof of concept

Reproduced on a local Docker build of NEMO 8.2.1 (commit aa5ac6e, `Dockerfile.splash_pad` demo data). `ned` (regular user) created access request 2 for physical access level 1 with description `SECRET-ACC: night work on the classified sample` and `commander` as buddy. The attacker is `tech`, a regular user with no reviewer, staff, facility manager or user office role.

1. Control: `tech` does not see request 2 in `/access_requests/`.
2. `GET /edit_access_request/2/` as `tech` returns HTTP 200 with the form filled from ned's request (the template renders the area, start and end, the buddies from `form.instance.other_users.all` and the description; the PoC checks for the description marker).

Lab output (unpatched):

```
[control] tech /access_requests/ shows ned request: False
[C] tech GET edit_access_request/2 -> HTTP 200; shows ned description: True
```

With the patch we proposed to the maintainer the same request returns HTTP 400, while ned (creator), commander (buddy on the request) and captain (reviewer) still open the form with HTTP 200.

## Impact

Any authenticated user can enumerate every temporary physical access request in the facility: who asked to be in which area, at which times outside normal access (nights, weekends), with whom, and the stated reason. In a shared research facility this tells a user when restricted areas will be occupied or empty and what other groups are working on.

CVSS 3.1: 4.3 (Medium), `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N`.

## Fix

Fixed upstream in commit 8eadb220ea (branch 8.3.0.dev). Users should upgrade to the first release that includes it.

## Timeline

- 2026-12-04: reported privately to the maintainer through GitHub Security Advisory GHSA-j277-fcx4-qq4h.
- 2026-12-05: fix committed upstream (8eadb220ea).
- 2026-12-05: the maintainer closed the advisory as fixed without publishing it, so no CVE was requested through GitHub.
- 2026-12-15: advisory published and CVE requested from VulDB.
