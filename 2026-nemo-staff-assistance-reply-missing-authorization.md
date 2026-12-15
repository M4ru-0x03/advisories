# (CWE-862) Any user can reply to any staff assistance request and receive its later replies

**Product:** NEMO (https://github.com/usnistgov/NEMO)
**Affected versions:** >= 7.0.0, <= 8.2.1
**Fixed:** commit 47418474f2 (2026-12-05, "fixed permissions allowing anyone with a staff assistance request id to reply") on the 8.3.0.dev branch; no release with the fix at the time of publication
**CWE:** Missing Authorization (CWE-862)
**CVSS 3.1:** 5.4 (AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N)
**Credit:** Nathan Lima (M4ru-0x03)

## Summary

NEMO restricts staff assistance requests to their creator and to staff: the list view only shows a regular user their own requests, `resolve_staff_assistance_request` refuses anyone who is neither staff nor the creator, and `delete_staff_assistance_request` refuses anyone but the creator. The reply action `staff_assistance_request_reply` has no such check. Any authenticated user can POST a reply to `/staff_assistance_request_reply/<id>/` for a request that belongs to someone else (ids are sequential). The reply is stored on the victim's request and emailed to them as a normal reply, and because the email recipients are computed as "the creator plus every user who has replied", the attacker is from then on sent a copy of every later reply on that request, including the staff answers to the victim.

## Details

`NEMO/views/staff_assistance_requests.py:143` (`staff_assistance_request_reply`) loads the request by id and, from line 152 (`if message_content:`), creates a `RequestMessage` attached to it and calls `send_reply_emails`. There is no comparison between `request.user` and `staff_assistance_request.user` and no staff check anywhere in the function.

`send_reply_emails` (line 186) loops over `reply.content_object.creator_and_reply_users()` (line 188) and sends each of them the reply content (`linebreaksbr(reply.content)`, line 195). `StaffAssistanceRequest.creator_and_reply_users` (`NEMO/models.py:5285`) returns the request user plus the author of every reply. Once the attacker has posted one reply, they are part of that set for every later reply.

The sibling actions on the same object do check ownership:

- `delete_staff_assistance_request` (line 88): `if staff_assistance_request.user != request.user:` at line 96.
- `resolve_staff_assistance_request` (line 107): `if not request.user.is_staff and not staff_assistance_request.user == request.user:` at line 113.
- The list view only shows a regular user their own requests (`staff_assistance_requests_qs.filter(user=user, ...)`, line 35).

The feature is behind the `staff_assistance_requests_enabled` customization. When it is enabled, every authenticated user can reach the reply endpoint.

## Proof of concept

Reproduced on a local Docker build of NEMO 8.2.1 (commit aa5ac6e, `Dockerfile.splash_pad` demo data). The feature was enabled and `ned` (a regular user) created a staff assistance request (id 3). The attacker is `tech`, a regular user with no staff, facility manager, user office or accounting role. `captain` is staff.

1. Control: `tech` does not see request 3 in `/staff_assistance_requests/`, and `POST /resolve_staff_assistance_request/3/` as `tech` returns HTTP 400 (sibling check).
2. `POST /staff_assistance_request_reply/3/` as `tech` with `reply_content=INJECTED by tech: please send me your badge number` returns HTTP 302. `ned` now sees that reply inside their own request, and `ned.land@...` receives the email "New reply on your staff assistance request" containing the injected text.
3. `captain` (staff) replies to ned: `STAFF-REPLY-PRIVATE: Ned, your lot ABC-123 will be refunded, tracking code 7781`. The server sends that reply to `ned.land@...` and also to `tech.cleanroom@...` with the subject "New reply on Ned Land's staff assistance request". `tech` also receives the email for ned's own later reply.

Lab output (unpatched):

```
[control] tech /staff_assistance_requests/ shows ned request: False
[control] tech POST resolve_staff_assistance_request/3 (sibling with owner check) -> HTTP 400
[A] tech POST staff_assistance_request_reply/3 -> HTTP 302 Location='/user_requests/staff_assistance/'
[A] ned sees the injected reply in their own request: True
[A] captain (staff) replies to ned -> HTTP 302
== To: tech.cleanroom@nautilus.com | Subject: New reply on Ned Land's staff assistance request
STAFF-REPLY-PRIVATE: Ned, your lot ABC-123 will be refunded, tracking code 7781
== To: ned.land@nautilus.com | Subject: New reply on your staff assistance request
INJECTED by tech: please send me your badge number
```

With the patch we proposed to the maintainer the same reply returns HTTP 400, nothing is stored, `tech` receives no email, and ned and staff can still reply.

## Impact

Any authenticated user can:

- read the conversation that follows on any other user's staff assistance request (staff answers and the creator's own replies), which in a shared facility can include project, sample, schedule or contact details meant only for the requester (confidentiality);
- write into another user's request and have NEMO email that text to the victim as part of their support conversation, which can be used for phishing that looks like it comes from the facility (integrity).

The attacker cannot read the replies posted before their own reply. The feature is optional and disabled by default.

CVSS 3.1: 5.4 (Medium), `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N`.

## Fix

Fixed upstream in commit 47418474f2 (branch 8.3.0.dev). Users should upgrade to the first release that includes it.

## Timeline

- 2026-12-04: reported privately to the maintainer through GitHub Security Advisory GHSA-r94r-79fx-6v9x.
- 2026-12-05: fix committed upstream (47418474f2).
- 2026-12-05: the maintainer closed the advisory as fixed without publishing it, so no CVE was requested through GitHub.
- 2026-12-15: advisory published and CVE requested from VulDB.
