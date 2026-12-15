# (Missing Authorization) Any authenticated Flicket user can delete any ticket post and its attachments

**Product:** Flicket (https://github.com/evereux/flicket)
**Affected versions:** all versions before 0.4.0 (confirmed in 0.3.5 and 0.3.6)
**Fixed version:** 0.4.0 (commit c12d0f222063bf05d6eddeceafa8f356d55c2258)
**CWE:** CWE-862 Missing Authorization
**CVSS 3.1:** 8.1 High (AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H)
**Credit:** Nathan Lima (M4ru-0x03)

## Summary

Any authenticated Flicket user, not just an administrator, can permanently delete any ticket post (reply) and its file attachments, because `delete_post()` in `application/flicket/views/delete.py` was missing a `return` after rejecting a non-admin request. The authorization check ran, showed a warning, and execution continued into the deletion logic anyway.

## Details

In `application/flicket/views/delete.py`, `delete_post()` checked `if not g.user.is_admin:` and only called `flash(...)` in that branch, with no `return` or `redirect`. Control flow continued into building the `ConfirmPassword` form and, once the form validated, into deleting the post, its `FlicketUploads` rows and the files on disk (`os.remove(...)`).

`ConfirmPassword` only re-checks the password of the logged-in user (`check_password()` in `application/flicket/forms/forms_main.py`), not the user's role, so any user can satisfy it with their own password.

The three sibling actions in the same file stop the request on failure: `delete_ticket()`, `delete_category()` and `delete_department()` all `return redirect(...)` after the denial. `delete_post()` was the only one without it.

The post is looked up globally by id (`FlicketPost.query.filter_by(id=post_id).first()`), so the attack is not limited to the attacker's own tickets: any post on any ticket can be deleted.

## Proof of concept

1. Log in as a regular, non-admin user.
2. Pick the `post_id` of a reply you do not own (visible in the ticket page HTML; ids are sequential).
3. `GET /delete_post/<post_id>/` to get the confirmation form, then `POST` it with your own password.
4. The warning is shown, but the post, its attachments on disk and related rows are deleted.

## Impact

The lowest privilege level in the application can destroy ticket history and uploaded files belonging to any user or ticket, with no ownership or role restriction.

## Fix

Fixed in 0.4.0 by returning a redirect right after the warning, matching the sibling actions:

    if not g.user.is_admin:
        flash(gettext('You are not authorised to delete posts'), category='warning')
        return redirect('flicket_bp.tickets')

Users should upgrade to 0.4.0 or later.

## Timeline

- 2026-10-13: reported to the maintainer by email.
- 2026-10-27: maintainer confirmed and committed the fix.
- 2026-10-28: Flicket 0.4.0 released with the fix.
- 2026-10-29: CVE requested from MITRE (CNA-LR), later withdrawn after no assignment.
- 2026-12-15: CVE requested from VulDB and advisory published.
