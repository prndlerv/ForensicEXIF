let currentData = null;
let gpsMap = null;

const dropZone = document.getElementById("drop-zone");
const fileInput = document.getElementById("file-input");
const browseBtn = document.getElementById("browse-btn");
const uploadSection = document.getElementById("upload-section");
const loadingSection = document.getElementById("loading-section");
const resultsSection = document.getElementById("results-section");

// --- Drag & Drop ---
["dragenter", "dragover"].forEach(evt => {
    dropZone.addEventListener(evt, e => {
        e.preventDefault();
        e.stopPropagation();
        dropZone.classList.add("border-accent", "bg-accent-dim/20");
    });
});

["dragleave", "drop"].forEach(evt => {
    dropZone.addEventListener(evt, e => {
        e.preventDefault();
        e.stopPropagation();
        dropZone.classList.remove("border-accent", "bg-accent-dim/20");
    });
});

dropZone.addEventListener("drop", e => {
    const files = e.dataTransfer.files;
    if (files.length > 0) analyzeFile(files[0]);
});

browseBtn.addEventListener("click", () => fileInput.click());
fileInput.addEventListener("change", () => {
    if (fileInput.files.length > 0) analyzeFile(fileInput.files[0]);
});

// --- Tab Switching ---
document.querySelectorAll(".tab-btn").forEach(btn => {
    btn.addEventListener("click", () => {
        document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
        btn.classList.add("active");
        document.querySelectorAll(".tab-content").forEach(c => c.classList.add("hidden"));
        const tabId = "tab-" + btn.dataset.tab;
        document.getElementById(tabId).classList.remove("hidden");

        if (btn.dataset.tab === "gps" && gpsMap) {
            setTimeout(() => gpsMap.invalidateSize(), 100);
        }
    });
});

// --- Metadata Search ---
document.getElementById("meta-search").addEventListener("input", e => {
    const query = e.target.value.toLowerCase();
    document.querySelectorAll("#metadata-table-body tr").forEach(row => {
        const text = row.textContent.toLowerCase();
        row.style.display = text.includes(query) ? "" : "none";
    });
});

// --- Core: Analyze File ---
async function analyzeFile(file) {
    uploadSection.classList.add("hidden");
    loadingSection.classList.remove("hidden");
    resultsSection.classList.add("hidden");

    const formData = new FormData();
    formData.append("file", file);

    try {
        const resp = await fetch("/analyze", { method: "POST", body: formData });
        if (!resp.ok) {
            const err = await resp.json();
            throw new Error(err.error || "Analysis failed");
        }
        currentData = await resp.json();
        loadingSection.classList.add("hidden");
        renderResults(currentData);
        resultsSection.classList.remove("hidden");
        resultsSection.scrollIntoView({ behavior: "smooth" });
    } catch (err) {
        loadingSection.classList.add("hidden");
        uploadSection.classList.remove("hidden");
        alert("Error: " + err.message);
    }
}

// --- Render Results ---
function renderResults(data) {
    // File overview
    document.getElementById("result-filename").textContent = data.filename;
    document.getElementById("result-ext").textContent = "." + data.extension;
    document.getElementById("result-size").textContent = data.file_size_human;
    document.getElementById("result-magic").textContent =
        data.magic_bytes.detected_type + " (" + data.magic_bytes.detected_mime + ")";

    // File icon
    const iconEl = document.getElementById("file-icon").querySelector("i");
    const videoExts = ["mov", "mp4", "avi", "mkv", "webm", "m4v", "3gp"];
    if (videoExts.includes(data.extension)) {
        iconEl.className = "fa-solid fa-film text-accent text-2xl";
    } else if (data.extension === "pdf") {
        iconEl.className = "fa-solid fa-file-pdf text-accent text-2xl";
    } else {
        iconEl.className = "fa-solid fa-file-image text-accent text-2xl";
    }

    // Risk assessment
    renderRisk(data.forensic);

    // Metadata table
    renderMetadataTable(data.pil_metadata);

    // ExifTool raw
    const etRaw = document.getElementById("exiftool-raw");
    if (data.exiftool_metadata && !data.exiftool_metadata.exiftool_error) {
        etRaw.textContent = JSON.stringify(data.exiftool_metadata, null, 2);
    } else if (data.exiftool_metadata && data.exiftool_metadata.exiftool_available === false) {
        etRaw.textContent = "ExifTool is not installed on this system.\n\nInstall it with:\n  brew install exiftool    (macOS)\n  apt install exiftool     (Linux)\n  Download from https://exiftool.org (Windows)";
    } else {
        etRaw.textContent = JSON.stringify(data.exiftool_metadata, null, 2);
    }

    // Hashes
    document.getElementById("hash-md5").textContent = data.hashes.md5;
    document.getElementById("hash-sha1").textContent = data.hashes.sha1;
    document.getElementById("hash-sha256").textContent = data.hashes.sha256;

    // GPS
    renderGPS(data.pil_metadata);

    // Video
    const videoTabBtn = document.getElementById("video-tab-btn");
    if (data.ffprobe_metadata) {
        videoTabBtn.style.display = "";
        document.getElementById("video-raw").textContent = JSON.stringify(data.ffprobe_metadata, null, 2);
    } else {
        videoTabBtn.style.display = "none";
    }

    // Show/hide GPS tab
    const gpsTabBtn = document.getElementById("gps-tab-btn");
    const hasGPS = data.pil_metadata.GPS_Decimal_Latitude != null;
    gpsTabBtn.style.display = hasGPS ? "" : "none";
}

// --- Risk Assessment ---
function renderRisk(forensic) {
    const score = forensic.risk_score;
    const level = forensic.risk_level;

    const circle = document.getElementById("risk-circle");
    const circumference = 263.89;
    const offset = circumference - (score / 100) * circumference;
    circle.style.strokeDashoffset = offset;

    let strokeColor;
    if (level === "Low") strokeColor = "#7fd962";
    else if (level === "Medium") strokeColor = "#ffb454";
    else strokeColor = "#f26d78";
    circle.setAttribute("stroke", strokeColor);

    document.getElementById("risk-score").textContent = score;
    document.getElementById("risk-score").style.color = strokeColor;

    const badge = document.getElementById("risk-level-badge");
    badge.textContent = level + " Risk";
    if (level === "Low") badge.className = "px-3 py-1 rounded-full text-sm font-semibold bg-success/15 text-success";
    else if (level === "Medium") badge.className = "px-3 py-1 rounded-full text-sm font-semibold bg-warning/15 text-warning";
    else badge.className = "px-3 py-1 rounded-full text-sm font-semibold bg-danger/15 text-danger";

    document.getElementById("risk-findings-count").textContent =
        forensic.total_findings + " finding" + (forensic.total_findings !== 1 ? "s" : "");

    const findingsContainer = document.getElementById("risk-findings");
    findingsContainer.innerHTML = "";
    forensic.findings.forEach(f => {
        const sevIcon = f.severity === "high" ? "fa-circle-exclamation text-danger"
            : f.severity === "medium" ? "fa-triangle-exclamation text-warning"
            : "fa-circle-info text-accent";
        const div = document.createElement("div");
        div.className = "flex items-start gap-2 text-sm";
        div.innerHTML = `
            <i class="fa-solid ${sevIcon} mt-0.5 flex-shrink-0"></i>
            <div>
                <span class="text-xs text-muted uppercase tracking-wider">${f.category}</span>
                <p class="text-gray-300">${f.detail}</p>
            </div>`;
        findingsContainer.appendChild(div);
    });
}

// --- Metadata Table ---
function renderMetadataTable(meta) {
    const tbody = document.getElementById("metadata-table-body");
    tbody.innerHTML = "";

    const entries = Object.entries(meta).filter(([k]) =>
        !k.startsWith("GPS_") || k === "GPS_Decimal_Latitude" || k === "GPS_Decimal_Longitude"
    );

    if (entries.length === 0) {
        tbody.innerHTML = `<tr><td colspan="2" class="px-6 py-8 text-center text-muted">
            <i class="fa-solid fa-circle-exclamation mr-2"></i>No metadata found in this file.
        </td></tr>`;
        return;
    }

    entries.forEach(([key, value], i) => {
        const tr = document.createElement("tr");
        tr.className = i % 2 === 0 ? "bg-bg/30" : "";

        let displayValue = String(value);
        let valueClass = "text-gray-300";

        if (key.includes("GPS_GoogleMaps") || key.includes("GPS_OpenStreetMap")) {
            displayValue = `<a href="${value}" target="_blank" class="text-accent hover:underline">
                <i class="fa-solid fa-arrow-up-right-from-square mr-1"></i>${value}</a>`;
            valueClass = "";
        } else if (key === "GPS_Decimal_Latitude" || key === "GPS_Decimal_Longitude") {
            valueClass = "font-mono text-accent";
        } else if (displayValue.length > 100) {
            displayValue = `<span title="${escapeHtml(String(value))}">${escapeHtml(displayValue.substring(0, 100))}...</span>`;
        } else {
            displayValue = escapeHtml(displayValue);
        }

        tr.innerHTML = `
            <td class="px-6 py-2.5 font-mono text-xs text-muted whitespace-nowrap">${escapeHtml(key)}</td>
            <td class="px-6 py-2.5 ${valueClass} break-all">${displayValue}</td>`;
        tbody.appendChild(tr);
    });
}

// --- GPS Map ---
function renderGPS(meta) {
    const lat = meta.GPS_Decimal_Latitude;
    const lon = meta.GPS_Decimal_Longitude;

    document.getElementById("gps-lat").textContent = lat != null ? lat : "N/A";
    document.getElementById("gps-lon").textContent = lon != null ? lon : "N/A";
    document.getElementById("gps-alt").textContent = meta.GPSAltitude || "N/A";

    const gmapsLink = document.getElementById("gps-gmaps");
    if (lat != null && lon != null) {
        gmapsLink.href = `https://maps.google.com/?q=${lat},${lon}`;
        gmapsLink.style.display = "";
    } else {
        gmapsLink.style.display = "none";
    }

    if (lat == null || lon == null) return;

    if (!gpsMap) {
        gpsMap = L.map("gps-map").setView([lat, lon], 15);
        L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
            attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a>',
            maxZoom: 19,
        }).addTo(gpsMap);
    } else {
        gpsMap.setView([lat, lon], 15);
        gpsMap.eachLayer(layer => {
            if (layer instanceof L.Marker) gpsMap.removeLayer(layer);
        });
    }

    L.marker([lat, lon])
        .addTo(gpsMap)
        .bindPopup(`<b>GPS Location</b><br>Lat: ${lat}<br>Lon: ${lon}`)
        .openPopup();
}

// --- Export ---
function exportReport() {
    if (!currentData) return;
    const blob = new Blob([JSON.stringify(currentData, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `forensicexif_report_${currentData.filename}.json`;
    a.click();
    URL.revokeObjectURL(url);
}

// --- Reset ---
function resetApp() {
    currentData = null;
    resultsSection.classList.add("hidden");
    uploadSection.classList.remove("hidden");
    fileInput.value = "";
    if (gpsMap) {
        gpsMap.eachLayer(layer => {
            if (layer instanceof L.Marker) gpsMap.removeLayer(layer);
        });
    }
    document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
    document.querySelector(".tab-btn[data-tab='metadata']").classList.add("active");
    document.querySelectorAll(".tab-content").forEach(c => c.classList.add("hidden"));
    document.getElementById("tab-metadata").classList.remove("hidden");
    window.scrollTo({ top: 0, behavior: "smooth" });
}

// --- Helpers ---
function escapeHtml(str) {
    const div = document.createElement("div");
    div.textContent = str;
    return div.innerHTML;
}
