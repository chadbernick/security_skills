# file-upload (A04 Insecure Design): upload-no-validation

As of: 2026-12-24. Maps to CWE-434. The scanner checks PHP `move_uploaded_file`, Python `.save()` with the client filename, Node multer/express-fileupload, and Java `getOriginalFilename()`.

## What it is
An upload is saved to a web-reachable path with a client-chosen name and type. An uploaded `shell.php` then runs on request (remote code execution), or a hostile file is served to other users.

## Fix (change class: local)
- Allowlist extensions and verify content (`getimagesize()` for images, `finfo` for MIME); never trust `$_FILES['f']['type']` (client-supplied).
- Generate the stored name yourself (random id); discard the original name. Python: `secure_filename()` at minimum, a UUID better. Java: never `new File(dir, file.getOriginalFilename())`. Node: multer with `fileFilter` and `limits`.
- Store outside the web root, or on object storage, and serve through a handler with `Content-Type` and `Content-Disposition` set and `X-Content-Type-Options: nosniff`.
- Disable script execution in the upload directory; set a size limit; re-encode images.

## Verify
Rerun the scanner. Live: upload `x.php` and a `.jpg` containing PHP; neither may execute.

## Lab
DVWA `upload/source/low.php` stores the original filename under a web-served directory.

## Client-supplied file names (upload-client-filename)
`file.filename`, `originalname` and `getOriginalFilename()` are whatever the client sent, including `../../app/views/index.ejs` or `shell.php`. Store under a generated name (`uuid4().hex` plus an extension from an allowlist after checking the content type), keep the original name only as data in the database, and serve it back with `Content-Disposition: attachment; filename*=UTF-8''...`. `secure_filename()` (Werkzeug) strips path parts but still lets the client choose the extension.
