# Changelog

## 1.1.0 - 2026-12-03

### Added

- **Notes**, an Obsidian-style vault that replaces the old report editor: folders,
  a Markdown editor with syntax highlighting and a live preview (edit, split or
  read), `[[links]]` to notes and board nodes with autocomplete, backlinks and an
  outline, `![[embeds]]` of notes, sections and captures, callouts, task lists you
  tick in the preview, `#tags`, `==highlights==`, front matter, a graph view, a
  quick switcher (`Ctrl+O`) and templates (pentest report, box write-up, finding,
  daily log, AD and web checklists). Renaming a note rewrites every link to it.
  Embeds, callouts and tasks carry into the PDF.
- Node records list the notes that mention them.
- Delete a project, with its folder, from Settings (you type its name to confirm).
- Hash detection gives the exact hashcat mode per Kerberos etype and recognises
  secretsdump / pwdump lines, phpass, apr1, KeePass, MS Office, MSSQL,
  LDAP `{SSHA}` / `{SHA}`, Django PBKDF2 and Cisco type 8 / 9.
- A *Recalculate* button for CVSS 4.0 scores saved by earlier versions.
- Optional fonts (Inter, Virgil) dropped into `static/fonts/` are picked up on
  their own.

### Changed

- New interface: an engagement dashboard (open findings, risk by severity,
  compromise by asset type, assets, latest evidence), flat styling in both
  themes, severity colours validated for colour-blind readers, and the
  *ATLAS audit* wordmark.
- The Reports tab is now **Notes**. Notes are plain Markdown; the visual editor,
  which lost formatting on every save, is gone.
- PDF export keeps the text of nested list items, the numbering of ordered lists
  and box-drawing characters in code blocks (DejaVu Sans Mono, Consolas or Menlo
  when installed), and styles callouts and task lists.

### Fixed

- **CVSS 4.0 scores were wrong** for 97% of vectors, 37% of them in the wrong
  severity band. ATLAS now implements the official FIRST algorithm, validated
  against all 104,976 base vectors. CVSS 3.1 was already exact.
- One failed write (a finding linked to a node deleted in another tab, say) left
  SQLite locked: every later save waited 30 seconds and failed until a restart.
- Finding codes were handed out twice after a deletion.
- Links could cross projects: the server accepted assets, evidence, credentials
  and connections from another project, the UI offered the previous project's
  nodes, and undo could replay an action in another project.
- A board drawing could be saved into the wrong project after a quick switch.
- The *New project* dialog stayed open, so a second click created a duplicate.
- Deleting a finding, a credential or a node with records now asks first;
  Escape or a click outside no longer throws away an unsaved finding; closing
  the tab with unsaved changes asks first.
- Failed API calls show an error instead of failing silently.

### Security

- With TLS on, one client that connected and sent nothing froze the whole
  server. The handshake now runs per connection, with timeouts.
- A strict Content-Security-Policy on the page.
- Everything ATLAS writes under `data/` is created readable by its owner only.
- A malformed `Content-Length` or a database integrity error answers 400
  instead of hanging a thread or returning 500.
- The vault key leaves memory when the last session expires, the
  `<undecryptable>` placeholder can no longer overwrite a stored secret, and the
  login throttle no longer grows without bound.

## 1.0.0

First public release.
