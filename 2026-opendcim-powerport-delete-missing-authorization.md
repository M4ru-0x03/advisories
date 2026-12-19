# (Missing Authorization) openDCIM REST API lets any read-only user delete a device's power port and its connection

**Product:** openDCIM (https://github.com/opendcim/openDCIM)
**Affected versions:** <= 26.01 (latest release; also master before the fix)
**Fixed:** commit 718e6d6e7af7ab0414aeaf921a63f049d5d3dea8 (2026-12-18, "Add rights checking to the delete power port api route"); no release with the fix at the time of publication
**CWE:** Missing Authorization (CWE-862)
**CVSS 3.1:** 5.4 (AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:L)
**Credit:** Nathan Lima (M4ru-0x03)

## Summary

`DELETE /api/v1/powerport/{deviceid}` removes a power port from a device without checking that the caller may modify that device. The sibling `POST /api/v1/powerport/{deviceid}` requires WriteAccess, and `PowerPorts::updatePort()` and `PowerPorts::removePorts()` check write rights on the device, but the delete route and `PowerPorts::removePort()` check nothing. An account with only ReadAccess can delete the last power port of any device, which also clears the connection recorded on the other end of the cable (the PDU or panel outlet).

## Details

In 26.01, `api/v1/deleteRoutes.php`:

    $app->delete( '/powerport/{deviceid}', function( Request $request, Response $response, $args ) use ($app) {
        $deviceid = intval($args["deviceid"]);
        $pp=new PowerPorts();
        $pp->DeviceID=$deviceid;
        $vars = $request->getQueryParams() ?: $request->getParsedBody();
        foreach($vars as $prop => $val){ if ( property_exists( $pp, $prop )) { $pp->$prop=$val; } }
        ...
        $portlist=$pp->getPorts();
        $lastport=end($portlist);
        if($lastport->PortNumber!=$pp->PortNumber){
            ... // moves the last port into place through updatePort(), which does check rights
        }else{ // Last available port, just delete it.
            if($pp->removePort()){

The route has no `$person` check. `PowerPorts::removePort()` (`classes/PowerPorts.class.php`) calls `removeConnection()`, which clears `ConnectedDeviceID` and `ConnectedPort` on the port at the other end, and then deletes the row, without loading the device or checking `Rights`. When the requested port is not the last one, the route goes through `updatePort()` first and a user without write rights is rejected there; when `PortNumber` is the last port of the device, the route calls `removePort()` directly and the delete succeeds.

## Proof of concept

Tested on a local Docker install of the 26.01 release (PHP 8.2, Apache basic auth, MariaDB 10.11). Users: `reader` (ReadAccess only) and `writer` (ReadAccess and WriteAccess). Device 1 has power ports 1 to 3; port 3 is connected to outlet 7 of device 2 (a PDU).

    curl -u reader:readerpass -X DELETE "http://HOST/api/v1/powerport/1?PortNumber=3"
    {"error":false,"errorcode":200}

`fac_PowerPorts` before and after (DeviceID/PortNumber -> ConnectedDeviceID/ConnectedPort):

    before: 1/1->-/-  1/2->-/-  1/3->2/7  2/7->1/3
    after:  1/1->-/-  1/2->-/-  2/7->-/-

On current master (after the fix) the same request returns `{"error":true,"errorcode":403,"message":"Unauthorized"}` and the table is unchanged, while `writer` can still delete the port.

## Impact

A user who should only be able to read the inventory can delete power ports of any device and erase the cabling record on the PDU or panel side. In a DCIM tool this data is used for power capacity and redundancy planning, so removing it silently leads to lost records and wrong decisions (integrity and availability of inventory data). CWE-862.

## Fix

Fixed upstream in commit 718e6d6e7af7ab0414aeaf921a63f049d5d3dea8, which loads the device and returns 403 unless `Rights` is `Write` before touching the ports. Users should upgrade to the first release that includes it.

## Timeline

- 2026-11-18: reported privately to the maintainer through GitHub Security Advisory GHSA-298m-jwhc-v53c.
- 2026-12-18: fix committed upstream (718e6d6) and the advisory closed without publishing it, so no CVE was requested through GitHub.
- 2026-12-19: advisory published.
