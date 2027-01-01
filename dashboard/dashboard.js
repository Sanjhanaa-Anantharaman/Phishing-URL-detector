const statusMessage = document.querySelector("#status");
const numberFormat = new Intl.NumberFormat();

function setStatus(message, isError = false) {
  statusMessage.textContent = message;
  statusMessage.classList.toggle("error", isError);
}

function renderBars(container, rows, labelFor, valueFor) {
  container.replaceChildren();
  const maximum = Math.max(1, ...rows.map(valueFor));
  for (const row of rows) {
    const item = document.createElement("div");
    item.className = "bar-row";

    const label = document.createElement("span");
    label.className = "bar-label";
    label.textContent = labelFor(row);

    const track = document.createElement("span");
    track.className = "bar-track";
    const fill = document.createElement("span");
    fill.className = "bar-fill";
    fill.style.width = `${(valueFor(row) / maximum) * 100}%`;
    track.append(fill);

    const count = document.createElement("span");
    count.className = "bar-count";
    count.textContent = numberFormat.format(valueFor(row));

    item.append(label, track, count);
    container.append(item);
  }
}

function renderFlaggedDomains(domains) {
  const body = document.querySelector("#flagged-domains");
  body.replaceChildren();
  document.querySelector("#no-domains").hidden = domains.length > 0;
  for (const domain of domains) {
    const row = document.createElement("tr");
    for (const value of [
      domain.domain,
      numberFormat.format(domain.count),
      `${Math.round(domain.avg_score * 100)}%`,
    ]) {
      const cell = document.createElement("td");
      cell.textContent = value;
      row.append(cell);
    }
    body.append(row);
  }
}

function renderLabels(counts) {
  const container = document.querySelector("#label-counts");
  container.replaceChildren();
  for (const label of ["low", "medium", "high"]) {
    const item = document.createElement("div");
    item.className = `label-card label-${label}`;
    const name = document.createElement("span");
    name.textContent = label;
    const count = document.createElement("strong");
    count.textContent = numberFormat.format(counts[label] || 0);
    item.append(name, count);
    container.append(item);
  }
}

async function loadDashboard() {
  try {
    setStatus("Refreshing live scan data…");
    const response = await fetch("/dashboard/stats", { cache: "no-store" });
    if (!response.ok) throw new Error(`Stats request failed (${response.status}).`);
    const stats = await response.json();

    document.querySelector("#total-scanned").textContent = numberFormat.format(stats.total_scanned);
    document.querySelector("#high-count").textContent = numberFormat.format(stats.label_counts.high);
    document.querySelector("#average-score").textContent = `${Math.round(stats.avg_score * 100)}%`;
    document.querySelector("#month-count").textContent = numberFormat.format(
      stats.daily_scan_counts.reduce((sum, day) => sum + day.count, 0),
    );
    renderBars(
      document.querySelector("#daily-scans"),
      stats.daily_scan_counts,
      (day) => day.date.slice(5),
      (day) => day.count,
    );
    renderBars(
      document.querySelector("#score-distribution"),
      stats.score_distribution,
      (bucket) => bucket.range,
      (bucket) => bucket.count,
    );
    renderFlaggedDomains(stats.top_flagged_domains);
    renderLabels(stats.label_counts);

    const updatedAt = new Date(stats.generated_at);
    document.querySelector("#updated-at").textContent = `Updated ${updatedAt.toLocaleString()}. Auto-refreshes every 30 seconds.`;
    setStatus("Live stats loaded.");
  } catch (error) {
    setStatus(error.message, true);
  }
}

document.querySelector("#refresh").addEventListener("click", loadDashboard);
void loadDashboard();
setInterval(loadDashboard, 30_000);
