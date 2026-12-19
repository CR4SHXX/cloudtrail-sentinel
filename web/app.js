"use strict";

const $ = (id) => document.getElementById(id);
const state = { analysis: null, busy: false, disabled: new Map(), page: "dashboard" };
const features = [
  ["event_count", "Nombre total d'événements"], ["unique_actions", "Actions API distinctes"],
  ["failed_requests", "Appels en échec"], ["sensitive_actions", "Actions sensibles"],
  ["unique_source_ips", "Adresses IP distinctes"], ["off_hours_events", "Événements hors horaires"],
  ["privilege_changes", "Modifications de privilèges"]
];
const integer = (value) => value === null || value === undefined ? "—" : Number(value).toLocaleString("fr-FR");
const score = (value) => value === null || value === undefined ? "—" : Number(value).toLocaleString("fr-FR", { minimumFractionDigits: 4, maximumFractionDigits: 4 });
const percent = (value) => value === null || value === undefined ? "—" : Number(value).toLocaleString("fr-FR", { style: "percent", maximumFractionDigits: 2 });
const datetime = (value) => {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString("fr-FR", { timeZone: "UTC", hour12: false });
};
const cellText = (value) => value === null || value === undefined ? "—" : Array.isArray(value) ? value.join(", ") : String(value);

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function verdict(flag) {
  return element("span", flag ? "Anormal" : "Normal", flag ? "tag anomaly" : "tag");
}

function eventIds(ids) {
  const details = element("details");
  details.append(element("summary", integer(ids.length)), element("pre", ids.join("\n")));
  return details;
}

function table(target, columns, rows) {
  const container = typeof target === "string" ? $(target) : target;
  const pageSize = 100;
  let currentPage = 0;
  function draw() {
  const result = element("table");
  const header = element("tr");
  columns.forEach((column) => {
    const th = element("th", column.label);
    th.scope = "col";
    header.append(th);
  });
  const head = element("thead");
  head.append(header);
  const body = element("tbody");
  rows.slice(currentPage * pageSize, (currentPage + 1) * pageSize).forEach((row) => {
    const tr = element("tr");
    columns.forEach((column) => {
      const td = element("td", undefined, column.className);
      const value = column.render ? column.render(row) : row[column.key];
      if (value instanceof Node) td.append(value);
      else td.textContent = cellText(value);
      tr.append(td);
    });
    body.append(tr);
  });
  result.append(head, body);
  container.replaceChildren(result);
  if (rows.length > pageSize) {
    const pages = Math.ceil(rows.length / pageSize);
    const controls = element("div", undefined, "pagination");
    controls.setAttribute("role", "group");
    controls.setAttribute("aria-label", "Page");
    const previous = element("button", "Précédent");
    previous.type = "button";
    previous.disabled = currentPage === 0;
    previous.addEventListener("click", () => { currentPage -= 1; draw(); container.scrollTop = 0; });
    const next = element("button", "Suivant");
    next.type = "button";
    next.disabled = currentPage === pages - 1;
    next.addEventListener("click", () => { currentPage += 1; draw(); container.scrollTop = 0; });
    controls.append(previous, element("span", `Page ${currentPage + 1} / ${pages} · ${integer(rows.length)}`), next);
    container.append(controls);
  }
  }
  draw();
}

function resultColumns() {
  return [
    { label: "Date / heure UTC", render: (row) => datetime(row.window_start) },
    { label: "Identité", key: "identity", className: "identifier" },
    { label: "Événements", key: "event_count" },
    { label: "Règles", render: (row) => verdict(row.rule_anomaly) },
    { label: "Isolation Forest", render: (row) => verdict(row.ml_anomaly) },
    { label: "Score d'anomalie", render: (row) => score(row.anomaly_score) },
    { label: "Règles déclenchées", render: (row) => row.rule_ids.join(", ") || "—" },
    { label: "Événements associés", render: (row) => eventIds(row.event_ids) }
  ];
}

function busy(value) {
  state.busy = value;
  document.body.setAttribute("aria-busy", String(value));
  if (value) {
    state.disabled.clear();
    document.querySelectorAll("button, input, select").forEach((control) => {
      state.disabled.set(control, control.disabled);
      control.disabled = true;
    });
  } else {
    state.disabled.forEach((disabled, control) => { control.disabled = disabled; });
    state.disabled.clear();
  }
}

async function request(url, options = {}) {
  const response = await fetch(url, { ...options, cache: "no-store" });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || `HTTP ${response.status}`);
  return data;
}

async function task(label, action) {
  if (state.busy) return;
  busy(true);
  $("error").hidden = true;
  $("error").textContent = "";
  $("status").textContent = `${label}…`;
  try {
    const message = await action();
    $("status").textContent = message || "";
  } catch (error) {
    $("error").textContent = error.message;
    $("error").hidden = false;
    $("status").textContent = "";
  } finally {
    busy(false);
  }
}

function exportLink(id, kind, windowId) {
  const link = $(id);
  if (!state.analysis) {
    link.removeAttribute("href");
    link.setAttribute("aria-disabled", "true");
    return;
  }
  const params = new URLSearchParams({ id: state.analysis.analysis_id });
  if (windowId) params.set("window_id", windowId);
  link.href = `/api/export/${kind}?${params}`;
  link.setAttribute("aria-disabled", "false");
  link.download = `sentinel_${kind}.csv`;
}

function svgNode(tag, attributes = {}, text) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  Object.entries(attributes).forEach(([key, value]) => node.setAttribute(key, String(value)));
  if (text !== undefined) node.textContent = text;
  return node;
}

function svgBase(container, label, height) {
  const svg = svgNode("svg", { viewBox: `0 0 900 ${height}`, role: "img", "aria-label": label });
  svg.append(svgNode("title", {}, label));
  $(container).replaceChildren(svg);
  return svg;
}

function renderActivity(rows) {
  const groups = new Map();
  rows.forEach((row) => {
    const key = row.window_start;
    const current = groups.get(key) || { time: new Date(key).getTime(), count: 0, anomaly: false };
    current.count += row.event_count;
    current.anomaly ||= row.any_anomaly;
    groups.set(key, current);
  });
  const points = [...groups.values()].sort((a, b) => a.time - b.time);
  const svg = svgBase("activity-chart", "Chronologie des activités", 205);
  if (!points.length) return;
  const first = points[0].time;
  const last = points[points.length - 1].time;
  const maximum = Math.max(...points.map((point) => point.count), 1);
  const x = (time) => first === last ? 460 : 45 + (time - first) / (last - first) * 810;
  const y = (count) => 165 - count / maximum * 140;
  [0, .5, 1].forEach((fraction) => {
    svg.append(svgNode("line", { x1: 45, x2: 855, y1: y(maximum * fraction), y2: y(maximum * fraction), stroke: "#e1e5eb" }));
    svg.append(svgNode("text", { x: 36, y: y(maximum * fraction) + 4, "text-anchor": "end", fill: "#535d6b", "font-size": 12 }, integer(Math.round(maximum * fraction))));
  });
  svg.append(svgNode("polyline", { points: points.map((point) => `${x(point.time)},${y(point.count)}`).join(" "), fill: "none", stroke: "#527ba9", "stroke-width": 2 }));
  points.forEach((point) => {
    const dot = svgNode("circle", { cx: x(point.time), cy: y(point.count), r: 4, fill: point.anomaly ? "#a85d3c" : "#527ba9" });
    dot.append(svgNode("title", {}, `${datetime(point.time)} UTC · ${point.count}`));
    svg.append(dot);
  });
  svg.append(svgNode("text", { x: 45, y: 195, fill: "#535d6b", "font-size": 12 }, datetime(first)));
  svg.append(svgNode("text", { x: 855, y: 195, "text-anchor": "end", fill: "#535d6b", "font-size": 12 }, datetime(last)));
}

function renderEventChart(events) {
  const names = [...new Set(events.map((event) => event.event_name))];
  const height = Math.max(150, names.length * 30 + 65);
  const svg = svgBase("event-chart", "Chronologie", height);
  if (!events.length) return;
  const times = events.map((event) => new Date(event.timestamp).getTime());
  const first = Math.min(...times);
  const last = Math.max(...times);
  const x = (time) => first === last ? 520 : 190 + (time - first) / (last - first) * 660;
  const y = (name) => 30 + names.indexOf(name) * 30;
  names.forEach((name) => {
    svg.append(svgNode("line", { x1: 190, x2: 850, y1: y(name), y2: y(name), stroke: "#e1e5eb" }));
    svg.append(svgNode("text", { x: 180, y: y(name) + 4, "text-anchor": "end", fill: "#535d6b", "font-size": 12 }, name));
  });
  events.forEach((event, index) => {
    const dot = svgNode("circle", { cx: x(times[index]), cy: y(event.event_name), r: 4, fill: event.error_code ? "#a85d3c" : "#527ba9" });
    dot.append(svgNode("title", {}, `${datetime(event.timestamp)} UTC · ${event.source_ip} · ${event.event_id}`));
    svg.append(dot);
  });
  svg.append(svgNode("text", { x: 190, y: height - 10, fill: "#535d6b", "font-size": 12 }, datetime(first)));
  svg.append(svgNode("text", { x: 850, y: height - 10, "text-anchor": "end", fill: "#535d6b", "font-size": 12 }, datetime(last)));
}

function setAnalysis(analysis) {
  state.analysis = analysis;
  $("source-name").textContent = analysis.source;
  $("audit-id").textContent = "Journal de l’analyse active · " + analysis.analysis_id;
  $("imported-events").textContent = integer(analysis.summary.imported_events);
  $("window-minutes").textContent = integer(analysis.window_minutes);
  [["metric-events", "events"], ["metric-identities", "identities"], ["metric-anomalies", "anomalies"], ["metric-alerts", "alerts"]].forEach(([id, key]) => { $(id).textContent = integer(analysis.summary[key]); });
  const normal = analysis.results.filter((row) => !row.any_anomaly).length;
  const anomaly = analysis.results.length - normal;
  $("normal-count").textContent = integer(normal);
  $("anomaly-count").textContent = integer(anomaly);
  $("normal-bar").style.width = `${analysis.results.length ? 100 * normal / analysis.results.length : 0}%`;
  $("anomaly-bar").style.width = `${analysis.results.length ? 100 * anomaly / analysis.results.length : 0}%`;
  renderActivity(analysis.results);
  table("dashboard-results", resultColumns(), analysis.results);
  table("demo-results", resultColumns(), analysis.results);
  const identities = [...new Set(analysis.results.map((row) => row.identity))].sort();
  $("identity-filter").replaceChildren(element("option", "Toutes"));
  $("identity-filter").firstElementChild.value = "";
  identities.forEach((identity) => {
    const option = element("option", identity);
    option.value = identity;
    $("identity-filter").append(option);
  });
  renderAnalysisResults();
  updateWindowSelect();
  exportLink("export-results", "results");
  exportLink("export-alerts", "alerts");
}

function renderAnalysisResults() {
  if (!state.analysis) return;
  const identity = $("identity-filter").value;
  const anomaliesOnly = $("anomaly-filter").checked;
  const rows = state.analysis.results.filter((row) => (!identity || row.identity === identity) && (!anomaliesOnly || row.any_anomaly));
  table("analysis-results", resultColumns(), rows);
}

function updateWindowSelect() {
  if (!state.analysis) return;
  const previous = $("window-select").value;
  const rows = state.analysis.results.filter((row) => $("all-windows").checked || row.any_anomaly);
  $("window-select").replaceChildren();
  rows.forEach((row) => {
    const option = element("option", `${datetime(row.window_start)} UTC · ${row.identity}`);
    option.value = row.window_id;
    $("window-select").append(option);
  });
  if (rows.some((row) => row.window_id === previous)) $("window-select").value = previous;
  $("no-alerts").hidden = rows.length > 0;
  $("investigation-detail").hidden = !rows.length;
  renderInvestigation();
}

function renderInvestigation() {
  if (!state.analysis) return;
  const row = state.analysis.results.find((item) => item.window_id === $("window-select").value);
  if (!row) return;
  const ids = new Set(row.event_ids);
  const events = state.analysis.events.filter((event) => ids.has(event.event_id));
  const details = [
    ["Identité IAM", row.identity], ["Période d'activité UTC", `${datetime(row.window_start)} → ${datetime(row.window_end)}`],
    ["Adresse(s) IP observée(s)", [...new Set(events.map((event) => event.source_ip))].join(", ")],
    ["Actions API réalisées", [...new Set(events.map((event) => event.event_name))].join(", ")],
    ["Règles", verdict(row.rule_anomaly)], ["Isolation Forest", verdict(row.ml_anomaly)],
    ["Score d'anomalie", score(row.anomaly_score)], ["Seuil", score(row.threshold)]
  ];
  $("window-details").replaceChildren();
  details.forEach(([label, value]) => {
    const dd = element("dd");
    if (value instanceof Node) dd.append(value); else dd.textContent = value;
    $("window-details").append(element("dt", label), dd);
  });
  table("feature-table", [
    { label: "Caractéristiques", key: "label" }, { label: "Valeur", key: "value" }, { label: "Médiane — entraînement", render: (item) => integer(item.median) }
  ], features.map(([key, label]) => ({ label, value: row[key], median: state.analysis.normal_feature_medians[key] })));
  table("rules-table", [
    { label: "Identifiant", key: "rule_id" }, { label: "Condition", key: "condition", className: "wrap" },
    { label: "Sévérité", key: "severity" }, { label: "Événements justificatifs", render: (alert) => eventIds(alert.event_ids) }
  ], row.rule_alerts);
  table("event-table", [
    { label: "Date / heure UTC", render: (event) => datetime(event.timestamp) }, { label: "eventID", key: "event_id", className: "identifier" },
    { label: "Actions API", key: "event_name" }, { label: "Adresse IP", key: "source_ip" }, { label: "errorCode", render: (event) => event.error_code || "—" }
  ], events);
  $("event-json").textContent = JSON.stringify(events.map((event) => ({ eventID: event.event_id, requestParameters: event.request_parameters, responseElements: event.response_elements, userIdentity: event.user_identity })), null, 2);
  renderEventChart(events);
  exportLink("export-events", "events", row.window_id);
}

function renderEvaluation(evaluation) {
  $("evaluation-id").textContent = "Journal de l’évaluation · " + evaluation.analysis_id;
  table("evaluation-metrics", [
    { label: "Méthode", key: "method" }, { label: "Precision", render: (row) => percent(row.precision) },
    { label: "Recall", render: (row) => percent(row.recall) }, { label: "F1-score", render: (row) => score(row.f1) },
    { label: "False Positive Rate", render: (row) => percent(row.fpr) },
    ...["tp", "fp", "tn", "fn", "n_windows"].map((key) => ({ label: key === "n_windows" ? "Fenêtres" : key.toUpperCase(), key }))
  ], evaluation.metrics);
  $("confusion-matrices").replaceChildren();
  evaluation.metrics.forEach((row) => {
    const section = element("section", undefined, "matrix");
    section.append(element("h3", row.method));
    table(section, [{ label: "Réel / Prédit", key: "label" }, { label: "Normal", key: "normal" }, { label: "Anormal", key: "anomaly" }], [
      { label: "Normal", normal: row.tn, anomaly: row.fp }, { label: "Anormal", normal: row.fn, anomaly: row.tp }
    ]);
    // table replaces its target; the heading is reattached after rendering.
    section.prepend(element("h3", row.method));
    $("confusion-matrices").append(section);
  });
  table("evaluation-delays", [
    { label: "Méthode", key: "method" }, { label: "Scénario", key: "scenario_type" },
    { label: "Identifiant", key: "scenario_id" }, { label: "Identité", key: "identity", className: "identifier" },
    { label: "Début UTC", render: (row) => datetime(row.start) }, { label: "Détection", render: (row) => row.detected ? "Oui" : "Non" },
    { label: "Première alerte UTC", render: (row) => datetime(row.first_alert_at) }, { label: "Délai (s)", render: (row) => integer(row.delay_seconds) }
  ], evaluation.delays);
  table("evaluation-errors", [
    { label: "Méthode", key: "method" }, { label: "Erreur", key: "error_type" },
    { label: "Scénario", key: "scenario_types" }, { label: "Identité", key: "identity", className: "identifier" },
    { label: "Date / heure UTC", render: (row) => datetime(row.window_start) }, { label: "Score d'anomalie", render: (row) => score(row.anomaly_score) }
  ], evaluation.errors);
}

async function evaluate() {
  await task("Évaluation des modèles", async () => { renderEvaluation(await request("/api/evaluation")); });
}

function selectPage(page) {
  if (state.busy) return;
  state.page = page;
  document.querySelectorAll("[role='tab']").forEach((tab) => {
    const selected = tab.dataset.page === page;
    tab.setAttribute("aria-selected", String(selected));
    tab.tabIndex = selected ? 0 : -1;
    $(tab.getAttribute("aria-controls")).hidden = !selected;
  });
  if (page === "evaluation") evaluate();
}

document.querySelectorAll("[role='tab']").forEach((tab) => {
  tab.addEventListener("click", () => selectPage(tab.dataset.page));
  tab.addEventListener("keydown", (event) => {
    if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(event.key) || state.busy) return;
    event.preventDefault();
    const tabs = [...document.querySelectorAll("[role='tab']")];
    let index = tabs.indexOf(tab);
    if (event.key === "Home") index = 0;
    else if (event.key === "End") index = tabs.length - 1;
    else index = (index + (event.key === "ArrowRight" ? 1 : -1) + tabs.length) % tabs.length;
    tabs[index].focus();
    selectPage(tabs[index].dataset.page);
  });
});

document.querySelectorAll("[data-dataset]").forEach((button) => button.addEventListener("click", () => task("Exécuter la détection", async () => {
  setAnalysis(await request("/api/demo", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ dataset: button.dataset.dataset }) }));
})));

$("upload-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const file = $("json-file").files[0];
  if (!file) return;
  task("Exécuter la détection", async () => {
    setAnalysis(await request(`/api/analyze?name=${encodeURIComponent(file.name)}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: file }));
  });
});
$("identity-filter").addEventListener("change", renderAnalysisResults);
$("anomaly-filter").addEventListener("change", renderAnalysisResults);
$("all-windows").addEventListener("change", updateWindowSelect);
$("window-select").addEventListener("change", renderInvestigation);
$("evaluate").addEventListener("click", evaluate);
function postEmpty(url) {
  return request(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
}

$("generate").addEventListener("click", () => task("Génération et analyse", async () => {
  const analysis = await postEmpty("/api/generate");
  setAnalysis(analysis);
  const flagged = analysis.summary.anomalies;
  return `Modèle existant utilisé · ${analysis.results.length - flagged} fenêtres normales et ${flagged} signalées.`;
}));

$("prepare").addEventListener("click", () => task("Entraînement", async () => {
  $("training-result").textContent = "";
  $("prepare").textContent = "Entraînement en cours…";
  try {
    await postEmpty("/api/prepare");
    $("training-result").textContent = "Modèle entraîné et sauvegardé. Il sera utilisé à la prochaine analyse.";
  } catch (error) {
    $("training-result").textContent = error.message;
    throw error;
  } finally {
    $("prepare").textContent = "Entraîner le modèle";
  }
}));

task("Chargement", async () => {
  const status = await request("/api/status");
  $("window-minutes").textContent = integer(status.window_minutes);
  $("prepare-panel").hidden = false;
  if (status.ready) setAnalysis(await request("/api/analysis"));
});
