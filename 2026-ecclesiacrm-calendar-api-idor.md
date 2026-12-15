# (IDOR) Any user can share another user's calendar with themselves, read and edit its events, or delete it, through the calendar API

**Product:** EcclesiaCRM (https://github.com/phili67/ecclesiacrm)
**Affected versions:** <= 8.0.1 (latest release; also master before the fix)
**Fixed:** commit dc302157e4c45546dc419fc3e61907b2623370f4 (2026-11-27, pull request #3011 "Calendar : security + enhancements"); no release with the fix at the time of publication
**CWE:** Authorization Bypass Through User-Controlled Key (CWE-639)
**CVSS 3.1:** 8.1 (AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N)
**Credit:** Nathan Lima (M4ru-0x03)

## Summary

The calendar endpoints under `/api/calendar/` take a `calIDs` value ("calendarid,instanceid") from the request and pass it straight to the CalDAV backend without checking that the calendar instance belongs to the logged-in user. Any authenticated user, with no particular rights, can therefore share any other user's personal calendar with themselves (`shareperson`), raise that share to read/write (`setrights`), and from then on read and change its events in their own calendar view, or simply delete the calendar with all its events (`delete`). The same applies to renaming, listing invites, stopping shares and changing colour or visibility. The event views themselves are scoped to the user's own principal, which is exactly why a self-share is enough to expose a calendar.

## Details

`CalendarService::realEvents()` (`src/EcclesiaCRM/Service/CalendarService.php:161`) and `CalendarV2Controller::getAllCalendarsForUser()` list only the calendars returned by `CalDavPDO::getCalendarsForUser('principals/' . <current user name>)`, that is, the instances whose `principaluri` is the current user. Only an administrator may change a calendar's description (`setCalendarDescriptionType`, `CalendarV2Controller.php:123`).

The calendar management methods in `src/EcclesiaCRM/APIControllers/CalendarV2Controller.php` do not check anything:

- `shareCalendarPerson` (line 513, `POST /api/calendar/shareperson` with `{calIDs, personID, notification}`), `shareCalendarFamily` (554) and `shareCalendarGroup` (608) call `CalDavPDO::updateInvites($calendarId, [new Sharee([... 'principal' => 'principals/<user of personID>', 'access' => ACCESS_READ, 'inviteStatus' => INVITE_ACCEPTED ...])])`.
- `setCalendarRights` (687, `POST /api/calendar/setrights` with `{calIDs, principal, rightAccess}`) rewrites the access of an existing share to read (1) or read/write (2).
- `deleteCalendar` (717, `POST /api/calendar/delete` with `{calIDs}`) calls `CalDavPDO::deleteCalendar($calendarId)`.
- `modifyCalendarName` (431), `getCalendarInvites` (467), `shareCalendarDelete` (485), `shareCalendarStop` (659), `calendarInfo` (253), `setCalendarColor` (306), `setCheckedCalendar` (337) and `showHideCalendars` (101) likewise act on whatever `calIDs` they receive.

The backend does not check either. In sabre/dav, authorization is done by the CalDAV server's ACL plugin, not by the PDO backend, and EcclesiaCRM's overrides keep that shape: `CalDavPDO::updateInvites()` (`src/EcclesiaCRM/sabre/CalDav/CalDavPDO.php:84`) inserts a new `calendarinstances` row for the sharee, copied from the instance id it is given, with the invite already accepted; `CalDavPDO::deleteCalendar()` (line 194) deletes the calendar, all of its instances and all of its events whenever the given instance id is the owner's instance (`access = 1`). Calendar and instance ids are sequential integers, and `calendarInfo`/`getinvites` return the owner's name and the share list for any id, so victims' calendars are easy to find.

## Proof of concept

The backend part was run against the real `CalDavPDO` class of current `master` (a8ae63b, 9.0.0) on sabre/dav 4.7.1 (the version in `composer.lock`) and the `calendars`, `calendarinstances`, `calendarchanges` and `events_event` tables from `src/mysql/install/Install.sql`, calling it with exactly the arguments the controller methods build from the request (the controllers' Propel lookups of the sharee's user name and e-mail replaced by constants). Seed: user `pastor` owns calendar 1 (owner instance 1) with the event "Counselling - J. Doe (marriage crisis)"; user `mallory`, an ordinary user, owns calendar 2 (instance 2).

```
0. calendars mallory sees before:
   Mallory [2,2, access 1] events: []
1. shareperson on the pastor's calendar -> invites: [["principals\/mallory",2,2],["principals\/pastor",1,2]]
2. calendars mallory sees now:
   Mallory [2,2, access 1] events: []
   Pastor personal [1,3, access 2] events: ["Counselling - J. Doe (marriage crisis)"]
3. setrights -> mallory access: 3 (3 = read/write)
4. delete -> pastor calendar rows: calendars=0 instances=0 events=0
```

The corresponding requests, sent from `mallory`'s browser session with the `Authorization: Bearer <window.CRM.jwtToken>` header the application's own JavaScript sends:

```
POST /api/calendar/shareperson   {"calIDs":"1,1","personID":<mallory's person id>,"notification":false}
POST /api/calendar/setckecked    {"calIDs":"1,3","isChecked":1}        (her new instance, so it shows in her calendar)
POST /api/calendar/setrights     {"calIDs":"1,1","principal":"principals/mallory","rightAccess":2}
POST /api/calendar/delete        {"calIDs":"1,1"}
```

After the first two requests the pastor's calendar and its events appear in mallory's calendar page (`/v2/calendar`, fed by `POST /api/calendar/getallevents`); after the third, her instance has `share-access` 3, which `CalendarService` treats as writeable (line 201) when it builds the calendar and event editor data; the fourth removes the calendar and every event in it.

## Impact

Any logged-in user of an EcclesiaCRM install can read every other user's personal calendar (pastoral appointments, counselling sessions and similar private entries), add, change and delete events in it, rename it, change who it is shared with, and permanently delete it with all its events. No rights beyond a login are needed and the targets can be enumerated by id. CWE-639 (Authorization Bypass Through User-Controlled Key).

## Fix

Fixed upstream in commit dc302157e4c45546dc419fc3e61907b2623370f4. Users should upgrade to the first release that includes it.

## Timeline

- 2026-11-19: reported privately to the maintainer through GitHub Security Advisory GHSA-cxww-qr99-p35c.
- 2026-11-27: fix committed upstream (dc302157e4).
- 2026-12-10: the maintainer closed the advisory as fixed without publishing it, so no CVE was requested through GitHub.
- 2026-12-15: advisory published and CVE requested from VulDB.
