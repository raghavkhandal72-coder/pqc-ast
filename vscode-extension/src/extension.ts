import * as vscode from "vscode";
import { spawn, ChildProcess } from "child_process";
import * as path from "path";
import { parseReport, groupByFile, summary, Finding } from "./mapping";

const LANGS = ["rust","python","javascript","typescript","javascriptreact","typescriptreact","go","java","csharp","c","cpp","swift"];
let diagnostics: vscode.DiagnosticCollection;
let statusBar: vscode.StatusBarItem;
let current: ChildProcess | undefined;
let runId = 0;
let debounce: NodeJS.Timeout | undefined;
const hoverByUri = new Map<string, Finding[]>();

function config() { return vscode.workspace.getConfiguration("pqcAst"); }

async function runScan(target: string, cwd: string): Promise<void> {
  const myRun = ++runId;
  current?.kill();
  const bin = config().get<string>("binaryPath", "pqc-ast");
  const args = ["scan", target, "--format", "json"];
  if (config().get<boolean>("includeTests", false)) args.push("--include-tests");
  const stdout = await new Promise<string>((resolve, reject) => {
    const proc = spawn(bin, args, { cwd });
    current = proc;
    let out = "", err = "";
    proc.stdout.on("data", d => (out += d));
    proc.stderr.on("data", d => (err += d));
    proc.on("error", (e: NodeJS.ErrnoException) => {
      if (e.code === "ENOENT") {
        vscode.window.showErrorMessage(
          `pqc-ast binary not found ("${bin}"). Install it with: cargo install pqc-ast — or set pqcAst.binaryPath.`);
      }
      reject(e);
    });
    proc.on("close", () => resolve(out));
  }).catch(() => "");
  if (myRun !== runId || !stdout) return; // stale run cancelled
  let findings: Finding[];
  try { findings = parseReport(stdout).findings; }
  catch { vscode.window.showErrorMessage("pqc-ast: could not parse scanner JSON output."); return; }
  diagnostics.clear(); hoverByUri.clear();
  for (const [file, diags] of groupByFile(findings)) {
    const uri = vscode.Uri.file(path.isAbsolute(file) ? file : path.join(cwd, file));
    hoverByUri.set(uri.toString(), findings.filter(f => f.file === file));
    diagnostics.set(uri, diags.map(d => {
      const diag = new vscode.Diagnostic(
        new vscode.Range(d.line, d.column, d.line, d.column + d.length),
        d.message,
        { error: vscode.DiagnosticSeverity.Error, warning: vscode.DiagnosticSeverity.Warning,
          information: vscode.DiagnosticSeverity.Information, hint: vscode.DiagnosticSeverity.Hint }[d.severity]);
      diag.code = d.code; diag.source = d.source;
      return diag;
    }));
  }
  statusBar.text = `$(shield) ${summary(findings)}`;
  statusBar.show();
}

function scanWorkspace() {
  const folder = vscode.workspace.workspaceFolders?.[0];
  if (!folder) { vscode.window.showWarningMessage("pqc-ast: open a folder first."); return; }
  void runScan(".", folder.uri.fsPath);
}
function scanFile(doc?: vscode.TextDocument) {
  const d = doc ?? vscode.window.activeTextEditor?.document;
  if (!d || d.uri.scheme !== "file") return;
  void runScan(d.uri.fsPath, path.dirname(d.uri.fsPath));
}

export function activate(context: vscode.ExtensionContext) {
  diagnostics = vscode.languages.createDiagnosticCollection("pqc-ast");
  statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 90);
  statusBar.command = "pqcAst.scanWorkspace";
  statusBar.text = "$(shield) pqc-ast";
  statusBar.show();
  context.subscriptions.push(
    diagnostics, statusBar,
    vscode.commands.registerCommand("pqcAst.scanWorkspace", scanWorkspace),
    vscode.commands.registerCommand("pqcAst.scanCurrentFile", () => scanFile()),
    vscode.workspace.onDidSaveTextDocument(doc => {
      if (!config().get<boolean>("scanOnSave", true) || !LANGS.includes(doc.languageId)) return;
      clearTimeout(debounce);
      debounce = setTimeout(() => scanFile(doc), 400);
    }),
    vscode.languages.registerHoverProvider(LANGS.map(l => ({ language: l })), {
      provideHover(doc, pos) {
        const findings = hoverByUri.get(doc.uri.toString()) ?? [];
        const f = findings.find(x => x.line - 1 === pos.line);
        if (!f) return undefined;
        const { mapFinding } = require("./mapping") as typeof import("./mapping");
        return new vscode.Hover(new vscode.MarkdownString(mapFinding(f).hoverMarkdown));
      },
    }),
  );
}
export function deactivate() { current?.kill(); }
