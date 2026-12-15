# (CWE-639) Adjustment request form lets any user read other users' requests and charges and file adjustments on them

**Product:** NEMO (https://github.com/usnistgov/NEMO)
**Affected versions:** >= 4.5.0, <= 8.2.1
**Fixed:** commit d9b8fea7d5 (2026-12-05, "fixed permissions not checked when using direct link for adjustment requests") on the 8.3.0.dev branch; no release with the fix at the time of publication
**CWE:** Authorization Bypass Through User-Controlled Key (CWE-639)
**CVSS 3.1:** 5.4 (AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N)
**Credit:** Nathan Lima (M4ru-0x03)

## Summary

NEMO shows a regular user only their own adjustment requests and only their own charges: the list view falls back to `my_requests` for users who are not reviewers or facility staff, `adjustment_request_reply` refuses anyone who is neither the creator nor a reviewer, and the charge picker is filled by `adjustment_eligible_items(user)`, which only returns charges of the current user. The view behind the form, `create_adjustment_request`, does not apply these rules to the objects it loads from the URL:

1. `GET /edit_adjustment_request/<id>/` renders the edit form of any adjustment request (ids are sequential). The creator/reviewer check exists, but only inside `if request.method == "POST"`, so the form with the other user's description, charge, requested changes and project list is returned with HTTP 200.
2. `GET /create_adjustment_request/<item_type_id>/<item_id>/` loads any billable item (tool usage, area access, missed reservation, staff time, training, consumable withdrawal) by id and renders it with the customer's name, operator, times and project, plus the list of the customer's projects. A POST to the same URL creates an adjustment request (for example a request to waive the charge) on that other user's charge, with the attacker as creator. Because NEMO allows only one open adjustment request per charge, the real customer is then refused when they try to file their own request ("There is already an adjustment request for this charge").

## Details

`NEMO/views/adjustment_requests.py:156` (`create_adjustment_request`) serves `create_adjustment_request/`, `create_adjustment_request/<item_type_id>/<item_id>/`, `edit_adjustment_request/<request_id>/` and `edit_adjustment_request/<request_id>/<item_type_id>/<item_id>/`.

- Line 162 loads `AdjustmentRequest.objects.get(id=request_id)` with no ownership filter.
- Lines 166 to 168 load the charge from the URL with `item_type.get_object_for_this_type(pk=item_id)`, and lines 197 to 201 let the charge from the POSTed `item_type`/`item_id` take priority. Neither is compared with the current user.
- Lines 207 to 212 set `customer = charge.get_customer()` and put `customer.projects` in the template context (`customer_projects`). The template shows the charge with `form.instance.item|billable_display:user` (`adjustment_request.html:66`), which calls `BillableItemMixin.get_display` (`NEMO/mixins.py:305`): item, "for <customer>", operator, start and end, "charged to <project>".
- The only authorization on an existing request is at lines 226 to 227 (`if adjustment_request.creator != user and user not in adjustment_request.reviewers(): errors.append("You are not allowed to edit this request.")`), inside `if request.method == "POST":` (line 218). A GET goes straight to `render` at line 272.
- For a new request, line 236 sets `form.instance.creator = user` and saves. `AdjustmentRequestForm.clean` (`NEMO/forms.py:570`) and `AdjustmentRequest.clean` (`NEMO/models.py:5607`) validate dates, quantity and duplicates, but never check that the charge belongs to the creator. `AdjustmentRequest.clean` rejects a second open request on the same charge (`models.py:5618`), which is what locks the real customer out.

The sibling code paths on the same objects do apply the rule:

- `adjustment_request_reply` (line 277): `elif user != adjustment_request.creator and user not in adjustment_request.reviewers():` at line 288.
- The list view: `adj_requests = my_requests` for users who are not reviewers or facility staff (line 89).
- `adjustment_eligible_items` (line 460) builds the charge picker only from `Reservation.objects.filter(user=user, ...)`, `UsageEvent.objects.filter(user=user, ...)`, `AreaAccessRecord.objects.filter(customer=user, ...)` and so on.

Adjustment requests are behind the `adjustment_requests_enabled` customization. When it is set to `enabled`, every authenticated user can reach these routes.

## Proof of concept

Reproduced on a local Docker build of NEMO 8.2.1 (commit aa5ac6e, `Dockerfile.splash_pad` demo data) with `adjustment_requests_enabled=enabled`. `ned` (regular user) owns adjustment request 2 (description `SECRET-ADJ: charge my usage to the confidential DARPA project instead`) and a finished tool usage (UsageEvent 5, content type 38) charged to their project "Cleanroom Eng". The attacker is `tech`, a regular user with no reviewer, staff, facility manager, user office or accounting role.

1. Control: `tech` does not see request 2 in `/adjustment_requests/0/`, and `POST /adjustment_request_reply/2/` as `tech` returns HTTP 400 (sibling check).
2. `GET /edit_adjustment_request/2/` as `tech` returns HTTP 200 with ned's description and charge in the form.
3. `GET /create_adjustment_request/38/5/` as `tech` returns HTTP 200 with ned's charge ("... for Ned Land ...") and ned's project "Cleanroom Eng" in the project list.
4. `POST /create_adjustment_request/38/5/` as `tech` with `item_type=38&item_id=5&waive=on&description=...` returns HTTP 302. The database now holds a pending adjustment request on ned's charge with `creator=tech` and `waive=True`.
5. `ned` then posts their own request for the same charge and gets the form back with "There is already an adjustment request for this charge".

Lab output (unpatched):

```
[control] tech /adjustment_requests/0/ shows ned request: False
[control] tech POST adjustment_request_reply/2 (sibling with creator/reviewer check) -> HTTP 400
[B] tech GET edit_adjustment_request/2 -> HTTP 200; shows ned description: True
[D] tech GET create_adjustment_request/38/5 (ned charge) -> HTTP 200; shows "for Ned": True; lists ned project 'Cleanroom Eng': True
[D] tech POST create_adjustment_request/38/5 (waive ned charge) -> HTTP 302 Location='/user_requests/adjustment/'
[D] ned POST create_adjustment_request on own charge -> HTTP 200; blocked by "already an adjustment request": True
AR 5 creator= tech customer= ned waive= True status= Pending
```

With the patch we proposed to the maintainer, steps 2 to 4 return HTTP 400, no request is created, and ned files their own request normally (HTTP 302). The creator, a reviewer and an accounting officer still open the edit form of request 2 (HTTP 200).

## Impact

Any authenticated user can:

- read every adjustment request in the facility by iterating ids: the requester, the description (which typically explains billing disputes, project changes or problems with a tool run), the charge and the requested changes;
- read any user's billable activity by iterating charge ids: which tool or area they used, when, who operated it and which project was charged, plus the list of that user's projects;
- file adjustment requests on other users' charges. Reviewers receive them as normal requests from the attacker, and while one is open the real customer cannot file their own request for that charge.

CVSS 3.1: 5.4 (Medium), `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N`.

## Fix

Fixed upstream in commit d9b8fea7d5 (branch 8.3.0.dev). Users should upgrade to the first release that includes it.

## Timeline

- 2026-12-04: reported privately to the maintainer through GitHub Security Advisory GHSA-5rj2-4532-cxh8.
- 2026-12-05: fix committed upstream (d9b8fea7d5).
- 2026-12-05: the maintainer closed the advisory as fixed without publishing it, so no CVE was requested through GitHub.
- 2026-12-15: advisory published and CVE requested from VulDB.
