# (Argument Injection) Dolibarr passes uploaded file names unsafely to the external pdftotext/docling converter

**Product:** Dolibarr ERP CRM (https://github.com/Dolibarr/dolibarr)
**Affected versions:** 21.0.0 to 23.0.4 (docling converter) and 24.0.0 to 24.0.2 (docling and pdftotext converters)
**Fixed version:** 24.0.3 (commit 2958d93bc20c4f8007ea32bf55519bbc6ad01f9a)
**CWE:** CWE-88 Improper Neutralization of Argument Delimiters in a Command (Argument Injection)
**CVSS 3.1:** 5.0 Medium (AV:N/AC:L/PR:L/UI:N/S:C/C:N/I:L/A:N)
**Credit:** Nathan Lima (M4ru-0x03)

## Summary

`dolDocToText()`, used to extract text from uploaded PDFs for full text indexing, built the external converter's command line by wrapping the file path in manually added single quotes and escaping it with `escapeshellcmd()` instead of `escapeshellarg()`. A crafted file name can therefore inject extra arguments into the `pdftotext` or `docling` command. Any authenticated user who can upload a PDF anywhere in Dolibarr can choose that name, and `dol_sanitizeFileName()` keeps the single quote by default.

## Details

In `htdocs/core/lib/files.lib.php`, `dolDocToText()` built the commands as:

    $cmd = ... . " " . $params ." '".escapeshellcmd($filetoprocess)."' - ";
    $cmd = ... . " --from pdf --to text '".escapeshellcmd($filetoprocess)."'";

and passed them to `Utils::executeCLI()` with `$noescapecommand = 1`, whose docblock states that the caller must already have sanitized the command.

`escapeshellcmd()` makes a whole unquoted command line safe; it does not make a value safe inside quotes added by someone else. A file name with single quotes closes the wrapping quote early, and space separated words after it become extra arguments to the converter. Shell metacharacters (`;`, `&`, `|`, backticks, `$(...)`) are still escaped, so this does not start a new shell command; it gives the attacker extra arguments to the converter binary.

`$filetoprocess` comes from the stored file name, which `dol_add_file_process()` cleans with `dol_sanitizeFileName()` using the default `$includequotes = 0`, so single quotes are kept.

The root mistake is the same as in this project's earlier `MAIN_ODT_AS_PDF` command injection (GHSA-w5j3-8fcr-h87w): a string passed through `escapeshellcmd()` and then wrapped in manual quotes.

## Proof of concept

Preconditions: an authenticated user allowed to attach files, and full text indexing enabled by an administrator (`MAIN_SAVE_FILE_CONTENT_AS_TEXT` set to `pdftotext` or `docling`).

Upload a PDF named:

    x' --upw malicious_flag_value y'.pdf

The resulting command is:

    pdftotext -nodiag -layout '.../x' --upw malicious_flag_value y'.pdf' -

which the shell parses with `--upw` and `malicious_flag_value` as extra arguments to `pdftotext`. The escaping behavior was verified against PHP's `escapeshellcmd()` directly; the application side was confirmed by source review.

## Impact

On instances with PDF full text indexing enabled, any user who can upload a file can add arbitrary arguments to the converter command that Dolibarr runs on the server. The effect depends on the converter's own options, and can include changing its behavior or where it writes output.

## Fix

Fixed in 24.0.3 by using `escapeshellarg()` and dropping the manual quotes:

    $cmd = ... . " " . $params ." ".escapeshellarg($filetoprocess)." - ";
    $cmd = ... . " --from pdf --to text ".escapeshellarg($filetoprocess);

Users should upgrade to 24.0.3 or later. There is no fixed 23.x release.

## Timeline

- 2026-10-11: reported to security@dolibarr.org.
- 2026-10-12: fix committed by the maintainer.
- 2026-10: CVE requested from MITRE (CNA-LR), later withdrawn after no assignment.
- 2026-11-11: Dolibarr 24.0.3 released with the fix.
- 2026-12-15: CVE requested from VulDB and advisory published.
