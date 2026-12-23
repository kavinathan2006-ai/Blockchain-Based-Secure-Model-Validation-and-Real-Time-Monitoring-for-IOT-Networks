let roundChart = null;
let threatChart = null;
let currentLanUrl = window.location.origin;

function showBanner(msg, isError = false) {
  const el = document.getElementById("action-banner");
  el.textContent = msg;
  el.classList.remove("hidden");
  el.style.borderColor = isError ? "#ef4444" : "#3b82f6";
  el.style.background = isError ? "rgba(239,68,68,0.14)" : "rgba(59,130,246,0.12)";
}

function setPill(id, label, ok, customText = null) {
  const el = document.getElementById(id);
  el.textContent = customText || `${label}: ${ok ? "Online" : "Offline"}`;
  el.className = `pill ${ok ? "pill-on" : "pill-off"}`;
}

async function connectMetaMask() {
  const btn = document.getElementById("btn-metamask");
  if (!window.ethereum) {
    showBanner("MetaMask extension not detected in browser. You can still use all Ganache-backed controls.", true);
    return;
  }
  try {
    const accounts = await window.ethereum.request({ method: "eth_requestAccounts" });
    if (accounts && accounts.length > 0) {
      btn.textContent = `MetaMask: ${accounts[0].slice(0, 6)}...${accounts[0].slice(-4)}`;
      showBanner(`Connected MetaMask account ${accounts[0]}`);
    }
  } catch (err) {
    showBanner(`MetaMask connection cancelled: ${err.message}`, true);
  }
}

async function uploadCsvDataset() {
  const input = document.getElementById("csv-file-input");
  if (!input.files || !input.files.length) {
    showBanner("Please select a CICIoT2023 .csv file first.", true);
    return;
  }
  const formData = new FormData();
  formData.append("file", input.files[0]);
  showBanner(`Uploading ${input.files[0].name} and retraining Global IDS model...`);
  try {
    const resp = await fetch("/api/dataset/upload", { method: "POST", body: formData });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || "CSV upload failed");
    const s = data.round_summary;
    showBanner(
      `Uploaded ${data.uploaded_file} (${data.setup.num_features} features). Round 1 Acc=${s.global_accuracy}%, F1=${s.global_f1}%`
    );
    input.value = "";
    await refreshDashboard();
  } catch (err) {
    showBanner(`Error: ${err.message}`, true);
  }
}

async function reloadDataset() {
  showBanner("Reloading dataset from data/ and retraining Global IDS model (Round 1)...");
  try {
    const resp = await fetch("/api/dataset/reload", { method: "POST" });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || "Dataset reload failed");
    const s = data.round_summary;
    showBanner(
      `Dataset reloaded (${data.setup.dataset_source}, ${data.setup.num_features} features). Round 1 Acc=${s.global_accuracy}%, F1=${s.global_f1}%`
    );
    await refreshDashboard();
  } catch (err) {
    showBanner(`Error: ${err.message}`, true);
  }
}

async function registerPhysicalDevice() {
  const deviceId = document.getElementById("phys-id").value.trim();
  const deviceType = document.getElementById("phys-type").value.trim() || "Physical Smart Device";
  const location = document.getElementById("phys-loc").value.trim() || "LAN / Field";
  const ipAddress = document.getElementById("phys-ip").value.trim();

  if (!deviceId) {
    showBanner("Please enter a Device ID (e.g. pi_camera_01).", true);
    return;
  }

  try {
    const resp = await fetch("/api/devices/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        device_id: deviceId,
        device_type: deviceType,
        location,
        ip_address: ipAddress,
      }),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || "Registration failed");
    const dev = data.device;
    const cmdBox = document.getElementById("phys-cmd-box");
    cmdBox.classList.remove("hidden");
    cmdBox.innerHTML =
      `<strong>Monitor Live:</strong> python physical_device_agent.py --server ${currentLanUrl} --device-id ${dev.device_id} --mode live<br>` +
      `<strong>Train FedProx on Device:</strong> python physical_device_agent.py --server ${currentLanUrl} --device-id ${dev.device_id} --mode fl-train`;
    showBanner(`Physical device '${dev.device_id}' registered on Ethereum (${dev.eth_address.slice(0, 12)}...) and MongoDB!`);
    document.getElementById("phys-id").value = "";
    await refreshDashboard();
  } catch (err) {
    showBanner(`Error: ${err.message}`, true);
  }
}

async function runFLRound(attackType) {
  const device = document.getElementById("fl-attack-device").value;
  showBanner(
    attackType === "none"
      ? "Running honest FedProx round across all smart devices..."
      : `Simulating FL ${attackType} attack from ${device}...`
  );
  try {
    const resp = await fetch("/api/fl/run-round", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        attack_device: attackType === "none" ? null : device,
        attack_type: attackType,
      }),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || "FL round failed");
    const s = data.round_summary;
    showBanner(
      `Round ${s.round} completed: Accepted=${s.accepted_count}, Rejected=${s.rejected_count}, Global Acc=${s.global_accuracy}%, F1=${s.global_f1}%`
    );
    await refreshDashboard();
  } catch (err) {
    showBanner(`Error: ${err.message}`, true);
  }
}

async function injectDeviceThreat() {
  const deviceId = document.getElementById("sim-device").value;
  const targetClass = parseInt(document.getElementById("sim-threat-class").value, 10);
  try {
    const resp = await fetch("/api/monitor/simulate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ device_id: deviceId, target_class: targetClass, count: 1 }),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || "Simulation failed");
    const ev = data.events[0];
    showBanner(
      `[${ev.device_id}] Classified as ${ev.threat_type} (${ev.confidence}% confidence, Severity: ${ev.severity})`,
      ev.is_malicious
    );
    await refreshDashboard();
  } catch (err) {
    showBanner(`Error: ${err.message}`, true);
  }
}

async function toggleLiveMonitor() {
  const resp = await fetch("/api/monitor/toggle", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({}),
  });
  const data = await resp.json();
  updateLiveButton(data.live_monitoring);
  showBanner(data.live_monitoring ? "Live smart device monitoring stream STARTED." : "Live monitoring stream PAUSED.");
}

function updateLiveButton(running) {
  const btn = document.getElementById("btn-live-toggle");
  btn.textContent = running ? "Stop Live Stream" : "Start Live Stream";
  btn.className = running ? "btn btn-warning" : "btn btn-success";
}

async function clearDevice(deviceId) {
  await fetch(`/api/devices/${deviceId}/clear`, { method: "POST" });
  showBanner(`Device ${deviceId} marked remediated & healthy.`);
  await refreshDashboard();
}

function syncDeviceDropdowns(devices) {
  for (const selectId of ["fl-attack-device", "sim-device"]) {
    const sel = document.getElementById(selectId);
    const prev = sel.value;
    const ids = devices.map((d) => d.device_id);
    if (sel.options.length !== ids.length || ids.some((id, idx) => sel.options[idx].value !== id)) {
      sel.innerHTML = ids.map((id) => `<option value="${id}">${id}</option>`).join("");
      if (prev && ids.includes(prev)) sel.value = prev;
    }
  }
}

function renderDevices(devices) {
  syncDeviceDropdowns(devices);
  const grid = document.getElementById("device-grid");
  grid.innerHTML = "";
  for (const d of devices) {
    const risk = d.risk_score || 0;
    const barColor = risk >= 50 ? "#ef4444" : risk >= 20 ? "#f59e0b" : "#10b981";
    const kindBadge = d.is_physical ? "PHYSICAL" : "SIMULATED";
    const card = document.createElement("div");
    card.className = `device-card status-${d.status}`;
    card.innerHTML = `
      <div class="device-top">
        <span class="device-name">${d.device_id}</span>
        <div>
          <span class="badge badge-${kindBadge}">${kindBadge}</span>
          <span class="badge badge-${d.status}">${d.status}</span>
        </div>
      </div>
      <div class="device-meta">${d.device_type || "Smart Device"} &bull; ${d.location || "Edge"}</div>
      <div class="device-meta">Eth: <code>${(d.eth_address || "").slice(0, 12)}...</code>${d.ip_address ? ` &bull; IP: <code>${d.ip_address}</code>` : ""}</div>
      <div class="device-meta">Key Status: <strong style="color:${d.public_key_pem ? "#34d399" : "#fbbf24"};">${d.public_key_pem ? "ECDSA Verified On-Chain" : "Pending"}</strong></div>
      <div class="device-meta">Last Threat: <strong>${d.last_threat || "None"}</strong></div>
      <div class="risk-bar-bg">
        <div class="risk-bar-fill" style="width:${risk}%; background:${barColor};"></div>
      </div>
      <div class="device-top">
        <small class="device-meta">Risk Score: ${risk}/100</small>
        ${d.status !== "HEALTHY" ? `<button class="btn btn-outline" style="padding:4px 8px;font-size:0.75rem;" onclick="clearDevice('${d.device_id}')">Clear / Remediate</button>` : ""}
      </div>
    `;
    grid.appendChild(card);
  }
}

function renderAlerts(alerts) {
  const tbody = document.getElementById("alerts-tbody");
  if (!alerts.length) {
    tbody.innerHTML = `<tr><td colspan="6" style="color:#94a3b8;">No threat alerts recorded yet. All smart devices healthy.</td></tr>`;
    return;
  }
  tbody.innerHTML = alerts
    .map(
      (a) => `
      <tr>
        <td>${(a.timestamp || "").replace("T", " ").slice(0, 19)}</td>
        <td><strong>${a.device_id}</strong><br><small style="color:#94a3b8;">${a.device_type || ""}${a.ip_address ? ` (${a.ip_address})` : ""}</small></td>
        <td><strong>${a.threat_type}</strong></td>
        <td><span class="badge badge-${a.severity}">${a.severity}</span></td>
        <td>${typeof a.confidence === "number" ? (a.confidence <= 1 ? (a.confidence * 100).toFixed(1) : a.confidence.toFixed(1)) : "--"}%</td>
        <td>${a.details || ""}</td>
      </tr>`
    )
    .join("");
}

function renderUpdates(updates) {
  const tbody = document.getElementById("updates-tbody");
  if (!updates.length) {
    tbody.innerHTML = `<tr><td colspan="8" style="color:#94a3b8;">No FL updates submitted yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = updates
    .map(
      (u) => `
      <tr>
        <td>#${u.update_id}</td>
        <td>${u.round}</td>
        <td>${u.device_id}</td>
        <td title="${u.ipfs_cid}"><code>${(u.ipfs_cid || "").slice(0, 14)}...</code></td>
        <td>${u.val_accuracy ?? "--"}%</td>
        <td>${u.cosine_similarity ?? "--"}</td>
        <td>${u.verified ? "YES" : "NO"}</td>
        <td><span class="badge ${u.accepted ? "badge-HEALTHY" : "badge-COMPROMISED"}">${u.status_reason}</span></td>
      </tr>`
    )
    .join("");
}

function renderCharts(rounds, breakdown) {
  const labels = rounds.map((r) => `Round ${r.round}`);
  const accData = rounds.map((r) => r.global_accuracy);
  const f1Data = rounds.map((r) => r.global_f1);

  if (!roundChart) {
    roundChart = new Chart(document.getElementById("roundChart"), {
      type: "line",
      data: {
        labels,
        datasets: [
          { label: "Accuracy (%)", data: accData, borderColor: "#3b82f6", tension: 0.25 },
          { label: "F1-Score (%)", data: f1Data, borderColor: "#10b981", tension: 0.25 },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: { y: { min: 0, max: 100 } },
      },
    });
  } else {
    roundChart.data.labels = labels;
    roundChart.data.datasets[0].data = accData;
    roundChart.data.datasets[1].data = f1Data;
    roundChart.update("none");
  }

  const tLabels = Object.keys(breakdown);
  const tCounts = Object.values(breakdown);
  const colorMap = {
    Benign: "#10b981",
    Data_Exfiltration_Malware: "#ef4444",
    Botnet_Malware: "#f97316",
    DDoS_Flood: "#dc2626",
    Recon_PortScan: "#f59e0b",
  };
  const colors = tLabels.map((k) => colorMap[k] || "#3b82f6");

  if (!threatChart) {
    threatChart = new Chart(document.getElementById("threatChart"), {
      type: "doughnut",
      data: {
        labels: tLabels.length ? tLabels : ["No Traffic Yet"],
        datasets: [{ data: tCounts.length ? tCounts : [1], backgroundColor: tLabels.length ? colors : ["#334155"] }],
      },
      options: { responsive: true, maintainAspectRatio: false },
    });
  } else {
    threatChart.data.labels = tLabels.length ? tLabels : ["No Traffic Yet"];
    threatChart.data.datasets[0].data = tCounts.length ? tCounts : [1];
    threatChart.data.datasets[0].backgroundColor = tLabels.length ? colors : ["#334155"];
    threatChart.update("none");
  }
}

async function refreshDashboard() {
  try {
    const [statusRes, devRes, roundRes, updRes, alertRes, anaRes] = await Promise.all([
      fetch("/api/status").then((r) => r.json()),
      fetch("/api/devices").then((r) => r.json()),
      fetch("/api/rounds").then((r) => r.json()),
      fetch("/api/updates?limit=30").then((r) => r.json()),
      fetch("/api/alerts?limit=30").then((r) => r.json()),
      fetch("/api/analytics").then((r) => r.json()),
    ]);

    setPill("pill-bc", "Blockchain", statusRes.services.blockchain);
    setPill("pill-ipfs", "IPFS", statusRes.services.ipfs);
    setPill("pill-mongo", "MongoDB", statusRes.services.mongodb);
    setPill("pill-model", "IDS Model", statusRes.services.model_ready);

    if (statusRes.dataset) {
      const ds = statusRes.dataset;
      setPill(
        "pill-dataset",
        "Dataset",
        true,
        `${ds.is_real_csv ? "Real CICIoT2023 CSV" : "Synthetic"} (${ds.num_features} feats)`
      );
      document.getElementById("dataset-hint").textContent =
        `Active dataset: ${ds.source} | ${ds.num_samples} samples | ${ds.num_features} features. Put CICIoT2023 CSV(s) in data/ and click "Reload CSV & Retrain".`;
    }

    if (statusRes.lan_url) {
      currentLanUrl = statusRes.lan_url;
      document.getElementById("lan-endpoint-hint").textContent =
        `Mobile UI: ${statusRes.lan_url}/mobile  |  API Ingest: ${statusRes.lan_url}/api/ingest`;
    }

    updateLiveButton(statusRes.services.live_monitoring);

    document.getElementById("kpi-acc").textContent = `${statusRes.latest_accuracy}%`;
    document.getElementById("kpi-f1").textContent = `F1-Score: ${statusRes.latest_f1}%`;
    document.getElementById("kpi-devices").textContent = `${statusRes.total_devices} (${statusRes.physical_devices || 0} physical)`;
    document.getElementById("kpi-contract").textContent = `Contract: ${
      statusRes.contract_address ? statusRes.contract_address.slice(0, 14) + "..." : "Not deployed"
    }`;
    document.getElementById("kpi-compromised").textContent = statusRes.compromised_devices;
    document.getElementById("kpi-compromised-card").classList.toggle(
      "alert-active",
      statusRes.compromised_devices > 0
    );
    document.getElementById("kpi-alerts").textContent = statusRes.total_alerts;
    document.getElementById("kpi-rounds").textContent = `FL Rounds Completed: ${statusRes.total_rounds}`;

    renderDevices(devRes.devices || []);
    renderAlerts(alertRes.alerts || []);
    renderUpdates(updRes.updates || []);
    renderCharts(roundRes.rounds || [], anaRes.threat_breakdown || {});
  } catch (err) {
    console.error("Dashboard refresh failed:", err);
  }
}

refreshDashboard();
setInterval(refreshDashboard, 2500);
