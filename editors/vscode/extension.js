'use strict';

const vscode = require('vscode');
const { complete, hover } = require('./language');
const { Checks, format } = require('./compiler');
const { workspace, languages } = vscode;

function compilerPath() {
  if (!workspace.isTrusted) return undefined;
  // Never use get(): a workspace/folder value must not choose an executable.
  return workspace.getConfiguration('sust').inspect('compilerPath')?.globalValue;
}

const range = ({ start, end }) => new vscode.Range(start.line, start.character, end.line, end.character);
const kinds = new Map([
  [3, 'Function'], [5, 'Field'], [6, 'Variable'], [7, 'Class'],
  [12, 'Value'], [14, 'Keyword'], [21, 'Constant']
]);

function activate(context) {
  const diagnostics = languages.createDiagnosticCollection('sust');
  const checks = new Checks(result => {
    diagnostics.set(vscode.Uri.parse(result.uri), result.diagnostics.map(d => {
      const issue = new vscode.Diagnostic(range(d.range), d.message, d.severity - 1);
      issue.source = d.source;
      issue.code = d.code;
      return issue;
    }));
  });
  function check(doc) {
    if (doc.languageId === 'sust') checks.update(doc.uri.toString(), doc.version, doc.getText(), compilerPath());
  }
  let formatter;
  function refresh() {
    formatter?.dispose();
    formatter = compilerPath() ? languages.registerDocumentFormattingEditProvider('sust', {
      async provideDocumentFormattingEdits(doc, _options, token) {
        const version = doc.version, file = compilerPath();
        try {
          const edits = await format(file, doc.getText());
          if (token.isCancellationRequested || doc.version !== version || compilerPath() !== file) return [];
          return edits.map(edit => vscode.TextEdit.replace(range(edit.range), edit.newText));
        } catch (error) {
          if (!token.isCancellationRequested) vscode.window.showWarningMessage(`Sust: ${error.message}`);
          return [];
        }
      }
    }) : undefined;
    workspace.textDocuments.forEach(check);
  }

  context.subscriptions.push(
    diagnostics, checks, { dispose: () => formatter?.dispose() },
    languages.registerCompletionItemProvider('sust', {
      provideCompletionItems(doc, pos) {
        return complete(doc.getText(), pos).map(item => {
          const result = new vscode.CompletionItem(item.label, vscode.CompletionItemKind[kinds.get(item.kind)]);
          result.detail = item.detail;
          return result;
        });
      }
    }, '.', ':'),
    languages.registerHoverProvider('sust', {
      provideHover(doc, pos) {
        const info = hover(doc.getText(), pos, checks.estimates(doc.uri.toString()));
        if (info) return new vscode.Hover(new vscode.MarkdownString().appendText(info.contents.value), range(info.range));
      }
    }),
    workspace.onDidOpenTextDocument(check),
    workspace.onDidChangeTextDocument(event => check(event.document)),
    workspace.onDidCloseTextDocument(doc => {
      checks.close(doc.uri.toString());
      diagnostics.delete(doc.uri);
    }),
    workspace.onDidGrantWorkspaceTrust(refresh),
    workspace.onDidChangeConfiguration(event => {
      if (event.affectsConfiguration('sust.compilerPath')) refresh();
    })
  );
  refresh();
}

module.exports = { activate };
