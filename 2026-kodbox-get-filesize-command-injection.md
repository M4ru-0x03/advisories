# (OS Command Injection) kodbox get_filesize() runs file names through the shell on 32-bit PHP builds

**Product:** kodbox (https://github.com/kalcaddle/kodbox)
**Affected versions:** <= 1.72.01 (latest release at the time of publication)
**Fixed:** not fixed at the time of publication
**CWE:** Improper Neutralization of Special Elements used in an OS Command (CWE-78)
**CVSS 3.1:** 7.5 (AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H)
**Credit:** Nathan Lima (M4ru-0x03)

## Summary

`get_filesize()`, the fallback kodbox uses to read a file's size on a 32-bit PHP build (where PHP's native `filesize()` cannot represent files over 2 GB), builds a shell command by interpolating the file's path into a double quoted argument with no escaping and runs it with `exec()`. kodbox's file name checks forbid the double quote on rename and on regular upload, but a name that comes from inside a zip archive is never checked: `kodZipArchive::extract()` calls `ZipArchive::extractTo()` and the entry names land on disk exactly as stored. An authenticated user who can upload a zip and extract it can therefore place a file whose name breaks out of the quotes. The next time the folder is listed, the injected command runs as the web server user. The vulnerable branch is only reached when `PHP_INT_SIZE < 8` (32-bit PHP) on a non-Windows host, or on Windows with the same quoting.

## Details

`app/function/file.function.php`, `get_filesize()`:

    function get_filesize($path){
        if(PHP_INT_SIZE >= 8 ) return @filesize($path);
        ...
        }else if ($exec_works){
            $cmd = ($iswin) ? "for %F in (\"$path\") do @echo %~zF" : "stat -c%s \"$path\"";
            @exec($cmd, $output);

On a 64-bit build the function returns before this branch. On a 32-bit build `$path` is placed inside `stat -c%s "..."` without `escapeshellarg()`.

The rename check `pathAllowCheck()` (`app/controller/explorer/index.class.php`) and the upload check `pathAllowReplace()` (`app/controller/explorer/upload.class.php`) both reject the double quote:

    $notAllow = array('/', '\\', ':', '*', '?', '"', '<', '>', '|');

Archive extraction goes around them. `app/sdks/archiveLib/kodZipArchive.class.php`:

    $result = $zip->extractTo($dest);

A zip entry name is not inspected by either check, and `"` and `;` are ordinary characters in a Unix file name. Uploading the `.zip` only sanitizes the zip's own file name, not the names of the entries inside it.

## Proof of concept

Preconditions: kodbox on a 32-bit PHP build, Linux or macOS, an authenticated account that can upload a `.zip` and use the extract action on it.

    python3 -c "import zipfile; zipfile.ZipFile('payload.zip','w').writestr('x\"; touch /tmp/pwned; echo \".txt', 'x')"

Upload `payload.zip`, run the extract action on it, then open the destination folder. This result comes from source analysis; I did not run it on a 32-bit build. `extractTo()` creates a file named `x"; touch /tmp/pwned; echo ".txt`, and when its size is read the command becomes:

    stat -c%s "x"; touch /tmp/pwned; echo ""

which runs `touch /tmp/pwned` as a second, attacker controlled command as the web server user. Any other command can replace `touch /tmp/pwned`.

## Impact

An authenticated user who can upload and extract an archive runs arbitrary operating system commands as the web server user on kodbox deployments running a 32-bit PHP build, by having the folder listed. 64-bit PHP builds are not affected.

## Fix

Escape the path before it reaches the shell:

    $safePath = escapeshellarg($path);
    $cmd = ($iswin) ? "for %F in ($safePath) do @echo %~zF" : "stat -c%s $safePath";

Checking archive entry names against `pathAllowCheck()` during extraction would also close the way a quote reaches disk.

## Timeline

- 2026-12-15: opened an issue (kalcaddle/kodbox#451) asking for a private security contact, without details.
- 2026-12-21: the maintainer answered with an email address and closed the issue. No fix or release addressing this was available (latest release 1.72.01 still contains the code above).
- 2026-12-21: advisory published.
