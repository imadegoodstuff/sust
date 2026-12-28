# Sust for VS Code and other editors

Open a `.sust` file in desktop VS Code. The extension includes a TextMate
grammar, bracket and comment handling, snippets, completions and hover.
Try `vault`, `gfn`, `state`, `require` or `transfer_token` in **Insert Snippet**.
Type `self.` to list state fields, or `:` for types. Inside a guarded function,
completion includes parameters, visible locals, constants and built-ins.
Hover over a declaration or built-in for its type or usage.

## Install offline

From the repository root, use Python 3.9+ to create a VSIX:

```sh
python editors/vscode/build.py
code --install-extension editors/vscode/dist/sust-0.1.0.vsix
```

Alternatively choose **Extensions: Install from VSIX…**. Only the VSIX is
needed on the target machine. No npm install, external language client or
separate Node installation is needed for the VS Code extension.

## Enable compiler features

Install a trusted local `sustc` with `audit` and `fmt` support. In VS Code
**User** settings (not `.vscode/settings.json`), set the path for the
machine running the extension:

```json
{
  "sust.compilerPath": "C:\\Tools\\sustc.exe",
  "[sust]": {
    "editor.defaultFormatter": "sustlanguage.sust",
    "editor.formatOnSave": true
  }
}
```

On Linux or macOS use an absolute path such as `/opt/sust/bin/sustc`.
In a remote window, install the compiler and set the user setting on the
remote extension host. The path is an executable, not a command line.
No PATH lookup, workspace override, shell, download or build is performed.
Without a configured path or in Restricted Mode, no compiler runs; delimiter
checks, completion, hover, snippets and highlighting still work.

In trusted workspaces, edits trigger `sustc audit` after a 200 ms pause.
Errors, warnings, informational messages and suggestions appear in Problems.
Hover over a guarded function name for estimated CU after a successful audit.
**Format Document** uses `sustc fmt` stdout and preserves LF or CRLF. Both
operations use a temporary copy of the current buffer, including unsaved
changes, and never pass the editor URI to the compiler. The copy is removed
after each run. The process timeout is 10 seconds and output limit is 4 MiB.

## Standalone language server

Use Node.js 20+ with the files in this directory. From the repository root:

```sh
node editors/vscode/server.js --stdio
node editors/vscode/server.js --stdio --sustc /opt/sust/bin/sustc
```

Choose one command in the editor's **user-level** language server configuration,
with an absolute script path. Use the second only for trusted projects.
For example, with Neovim 0.11+:

```lua
vim.filetype.add({ extension = { sust = "sust" } })
vim.lsp.config("sust", {
  cmd = { "node", "/opt/sust/editors/vscode/server.js", "--stdio",
          "--sustc", "/opt/sust/bin/sustc" },
  filetypes = { "sust" },
})
vim.lsp.enable("sust")
```

The server speaks LSP over stdin/stdout (JSON-RPC 2.0, `Content-Length` in
UTF-8 bytes, UTF-16 positions). It supports full-document sync, completion,
plain-text hover, push diagnostics and, with `--sustc`, document formatting.
The server cannot infer workspace trust. It ignores compiler paths in LSP
messages, initialization options and workspace files. Omit `--sustc` for
local language features only. Highlighting and snippets are VS Code
contributions, not LSP capabilities. Completion and hover use a tolerant
token scan, not the compiler's type checker. Input frames are limited to 16 MiB.

## Test

```sh
node --test editors/vscode/test/sust.test.js
```

The tests launch real server processes, exchange framed requests and
notifications, and exercise compiler integration using a subprocess fixture.
After building the VSIX, `python editors/vscode/test/install.py code` checks
installation in a temporary isolated profile (or substitute `cursor`).
For a compiler smoke test, open `examples/token_vault.sust` with the configured
compiler, hover over `pay`, introduce a type error without saving, undo it,
and run **Format Document**.
