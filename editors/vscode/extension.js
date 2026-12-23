const vscode = require("vscode");
const path = require("path");
const { scan } = require("../../src/scan");
const { card } = require("../../src/report");

function activate(context) {
  const out = vscode.window.createOutputChannel("SkillHold");
  const show = (reports) => {
    out.clear();
    for (const r of reports) out.appendLine(card(r) + "\n");
    out.show(true);
    const worst = reports.some(r => r.verdict === "BLOCK") ? "BLOCK"
      : reports.some(r => r.verdict === "REVIEW") ? "REVIEW" : "PASS";
    const msg = `SkillHold: ${worst} (${reports.length} scanned)`;
    if (worst === "BLOCK") vscode.window.showErrorMessage(msg);
    else if (worst === "REVIEW") vscode.window.showWarningMessage(msg);
    else vscode.window.showInformationMessage(msg);
  };
  context.subscriptions.push(vscode.commands.registerCommand("skillhold.scanFolder", async (uri) => {
    const target = uri && uri.fsPath || (vscode.workspace.workspaceFolders || [])[0]?.uri.fsPath;
    if (!target) return vscode.window.showErrorMessage("SkillHold: open a folder first.");
    show([scan(target)]);
  }));
  context.subscriptions.push(vscode.commands.registerCommand("skillhold.doctor", async () => {
    const home = require("os").homedir();
    const fs = require("fs");
    const dirs = [path.join(home, ".claude", "skills"), path.join(home, ".codex", "skills")]
      .filter(d => fs.existsSync(d));
    const reports = [];
    for (const d of dirs)
      for (const e of fs.readdirSync(d, { withFileTypes: true }))
        if (e.isDirectory()) reports.push(scan(path.join(d, e.name)));
    if (!reports.length) return vscode.window.showInformationMessage("SkillHold: no installed skills found.");
    show(reports);
  }));
}
function deactivate() {}
module.exports = { activate, deactivate };
