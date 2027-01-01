const statusMessage = document.querySelector("#status");
const metricRows = [
  ["PR-AUC", "pr_auc", "Ranking quality; affected by the phishing-heavy test-set prevalence."],
  ["ROC-AUC", "roc_auc", "How well scores rank phishing above benign URLs across thresholds."],
  ["Recall at 1% FPR", "recall_at_1pct_fpr", "Phishing caught near the 1% false-positive operating point."],
  ["Observed FPR at 1% target", "achieved_fpr_at_1pct", "False-positive rate measured at the selected threshold."],
  ["Threshold at 1% FPR", "threshold_at_1pct_fpr", "Score cutoff selected for the group-split test report."],
  ["Recall at 5% FPR", "recall_at_5pct_fpr", "Phishing caught near the 5% false-positive operating point."],
  ["Observed FPR at 5% target", "achieved_fpr_at_5pct", "False-positive rate measured at that operating point."],
  ["Threshold at 5% FPR", "threshold_at_5pct_fpr", "Score cutoff associated with the 5% false-positive point."],
];

function setStatus(message, isError = false) {
  statusMessage.textContent = message;
  statusMessage.classList.toggle("error", isError);
}

function metricText(value, key) {
  if (key.startsWith("threshold")) return Number(value).toFixed(4);
  return `${(Number(value) * 100).toFixed(2)}%`;
}

async function loadReport() {
  try {
    const response = await fetch("/dashboard/evaluation", { cache: "no-store" });
    if (!response.ok) throw new Error(`Evaluation request failed (${response.status}).`);
    const report = await response.json();

    document.querySelector("#model-details").textContent =
      `${report.model_name} v${report.model_version} · ${numberFormat.format(report.train_rows)} training rows · ${numberFormat.format(report.test_rows)} test rows · ${report.feature_count} features`;
    document.querySelector("#label-caveat").textContent = report.label_caveat;

    const body = document.querySelector("#metrics");
    body.replaceChildren();
    for (const [label, key, description] of metricRows) {
      const row = document.createElement("tr");
      for (const value of [label, metricText(report.metrics[key], key), description]) {
        const cell = document.createElement("td");
        cell.textContent = value;
        row.append(cell);
      }
      body.append(row);
    }
    setStatus(`Report generated from model metadata (${new Date(report.trained_at_utc).toLocaleDateString()}).`);
  } catch (error) {
    setStatus(error.message, true);
  }
}

const numberFormat = new Intl.NumberFormat();
void loadReport();
