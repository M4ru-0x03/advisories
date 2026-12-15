# (CWE-863) Usage data history ignores the settings that hide run data and project names from regular users

**Product:** NEMO (https://github.com/usnistgov/NEMO)
**Affected versions:** >= 4.5.0, <= 8.2.1
**Fixed:** commit b15df363b8 (2026-12-04, "fixed usage data history ignoring the settings that hide run data and project names from regular users") on the 8.3.0.dev branch; no release with the fix at the time of publication
**CWE:** Incorrect Authorization (CWE-863)
**CVSS 3.1:** 4.3 (AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N)
**Credit:** Nathan Lima (M4ru-0x03)

## Summary

NEMO has two facility settings that restrict what regular users can see about other users' tool runs: "Run data history: only show run data history tab for staff members" (`tool_control_hide_data_history_users`) and "Project Name" (`project_hide_project_info`, hide project names from everyone except staff). Both are applied only when templates are rendered. The endpoint that returns the run data history, `POST /usage_data_history/<tool_id>/`, checks neither: any authenticated user can request it for any tool and receives every user's run data (the answers each user typed in the tool's pre and post usage questions), the operator, the times and, with `show_project_info=on`, the project charged, also as CSV with `csv=all`, `csv=run` or `csv=pre`.

## Details

`NEMO/views/tool_control.py:227` (`usage_data_history`) only has `login_required` and `require_POST`. It reads `show_project_info` straight from the POST body (line 233), loads `UsageEvent.objects.filter(tool_id__in=tool_family_ids)` for the tool in the URL (line 238), optionally filtered by `data_history_user_id`, and returns the table (line 333) or the CSV (line 311). There is no reference to `tool_control_hide_data_history_users` or `project_hide_project_info` in the function.

The settings are only enforced in templates:

- `tool_control/tool_status.html:21` and `:62` only show the "Usage Data History" / "Run Data History" tab `{% if not hide_data_history or user.is_any_part_of_staff %}`.
- `tool_control/usage_data.html:84` only shows the "Show project information" checkbox `{% if customizations|get_item:"project_hide_project_info" != "enabled" or user.is_any_part_of_staff %}`.

The sibling view that shows the same data for a single run applies both settings on the server, because it renders them in the template that builds the response: `event_details/usage_details.html:80` and `:158` only show pre and post run data if the setting is off or the user is staff on the tool, the customer or the operator, and `:15` only shows the project if `project_hide_project_info` is off, the user is staff or the customer.

`tool_control_hide_data_history_users` exists since 4.5.0 (commit bd6b99cb, "added customization to hide tool usage data history for regular users") and `project_hide_project_info` since 8.1.0 (commit 3b03a6da). Both are off by default; a facility that turns them on expects run data and project names to be hidden from regular users.

## Proof of concept

Reproduced on a local Docker build of NEMO 8.2.1 (commit aa5ac6e, `Dockerfile.splash_pad` demo data) with both settings enabled. `ned` (regular user) has a finished run on tool 63 charged to project "Cleanroom Eng", with the post usage answer "Sample ID" = `SECRET-RUN: wafer NDA-42 for client Acme`. The attacker is `tech`, a regular user with no staff role.

1. Control: `GET /tool_status/63/` as `tech` does not offer the "Usage Data History" tab, and `GET /event_details/usage/5/` (ned's run) as `tech` shows neither the run data nor the project. `ned` sees the run data on the same page.
2. `POST /usage_data_history/63/` as `tech` with `data_history_last=all&show_project_info=on` returns HTTP 200 with ned's run, the project and the run data.
3. The same request with `csv=run` returns the CSV export.

Lab output (unpatched):

```
[control-E] tech tool_status/63: HTTP 200; "Usage Data History" tab offered: False
[control-E] tech GET event_details/usage/5 (sibling that applies both settings) -> HTTP 200; run data: False; project: False
[control-E] ned (owner) GET event_details/usage/5 -> HTTP 200; run data: True
[E] tech POST usage_data_history/63 -> HTTP 200; lists Ned Land: True; shows project 'Cleanroom Eng': True; shows ned run data: True
[E] tech POST usage_data_history/63 csv=run -> HTTP 200; lines: ['User,Operator,Project,End date,Sample ID', 'Ned Land,Ned Land,Cleanroom Eng,12/01/2026 6:50 a.m.,SECRET-RUN: wafer NDA-42 for client Acme']
```

With the patch we proposed to the maintainer the same requests return HTTP 403, and a staff user still gets the history with the project.

## Impact

In a facility that enabled these settings, any authenticated user can export, for every tool, what every other user entered in the tool's usage questions (sample names, materials, recipes, measurements, client references, whatever the facility asks for) and which project each run was charged to, which the facility configured NEMO to hide from them. The data is returned in bulk and as CSV.

The settings are off by default; with both off, run data history and project names are visible to users by design and there is no issue.

CVSS 3.1: 4.3 (Medium), `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N`.

## Fix

Fixed upstream in commit b15df363b8 (branch 8.3.0.dev). Users should upgrade to the first release that includes it.

## Timeline

- 2026-12-04: reported privately to the maintainer through GitHub Security Advisory GHSA-jq6p-4r34-mc8g.
- 2026-12-04: fix committed upstream (b15df363b8).
- 2026-12-04: the maintainer closed the advisory as fixed without publishing it, so no CVE was requested through GitHub.
- 2026-12-15: advisory published and CVE requested from VulDB.
