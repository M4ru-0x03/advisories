# (SSRF) KodExplorer app/getUrlTitle fetches any URL for any logged-in user

**Product:** KodExplorer (https://github.com/kalcaddle/KodExplorer)
**Affected versions:** <= 4.56 (master, commit 4145dc1; the latest tagged release is 4.55)
**Fixed:** not fixed at the time of publication
**CWE:** Server-Side Request Forgery (CWE-918)
**CVSS 3.1:** 4.3 (AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N)
**Credit:** Nathan Lima (M4ru-0x03)

## Summary

The `getUrlTitle` action of the `app` controller (used by the "add app" bookmark feature) passes the request parameter `url` straight to `curl_get_contents()` with no validation. Every other place in the code that fetches a user supplied URL first calls `request_url_safe()`. Any logged-in account can make the server send HTTP or HTTPS requests to any host and port, including loopback and private network addresses, and read the page `<title>` of the response.

## Details

`app/controller/app.class.php`:

    public function getUrlTitle(){
        $html = curl_get_contents($this->in['url']);
        $result = match_text($html,"<title>(.*)<\/title>");
        ...
        show_json($result);
    }

`curl_get_contents()` (`app/function/web.function.php`) wraps `url_request()`, which uses cURL with `CURLOPT_FOLLOWLOCATION` on and the protocols limited to HTTP and HTTPS. The sibling call sites validate the URL first, for example `explorer::serverDownload()` and `PluginBase::filePath()`:

    if(!request_url_safe($url)){show_json('url error!',false);}

`app.userApp`, in the same controller, is an ordinary write action for regular users, so `getUrlTitle` is reachable by any account.

## Proof of concept

Preconditions: any authenticated account. Based on source analysis; not run against a live instance.

    POST /?app/getUrlTitle
    url=http://127.0.0.1:6379/

The server requests the given address from its own network position. The reflected title, or its absence, tells the caller which internal hosts and ports answer, and lets the caller send GET requests to internal HTTP services.

## Impact

Any authenticated user can probe the internal network and reach services that are not exposed to the internet, including cloud metadata endpoints. Only the `<title>` text is returned, so confidentiality impact is limited.

## Fix

Apply the same check the sibling call sites use:

    if(!request_url_safe($this->in['url'])){
        show_json('url error!',false);
    }

## Timeline

- 2026-12-15: opened an issue (kalcaddle/kodbox#451, the maintainer's active repository) asking for a private security contact for both projects, without details.
- 2026-12-21: the maintainer answered with an email address and closed the issue. No fix was available.
- 2026-12-21: advisory published.
