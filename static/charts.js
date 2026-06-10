(function () {
    const palette = {
        checksum: ["#2f6b57", "#b54d2e", "#c39b55"],
        flows: "#274351",
        loss: "#8f1d22",
        jumps: "#8c5b00",
        ssrc: "#5f4b8b",
    };

    function initCharts() {
        const chartSection = document.querySelector("[data-chart-payload]");
        if (!chartSection) return;

        const payload = JSON.parse(chartSection.dataset.chartPayload);
        renderDonut(
            chartSection.querySelector('[data-chart="donut-checksum"]'),
            payload.checksum,
            palette.checksum,
            "UDP"
        );
        renderBars(
            chartSection.querySelector('[data-chart="bars-top-flows"]'),
            payload.top_flows,
            palette.flows,
            "frames"
        );
        renderBars(
            chartSection.querySelector('[data-chart="bars-rtp-loss"]'),
            payload.rtp_loss,
            palette.loss,
            "%"
        );
        renderBars(
            chartSection.querySelector('[data-chart="bars-rtp-jumps"]'),
            payload.rtp_jumps,
            palette.jumps,
            "jumps"
        );
        renderBars(
            chartSection.querySelector('[data-chart="bars-ssrc-variants"]'),
            payload.ssrc_variants,
            palette.ssrc,
            "variants"
        );
    }

    function renderDonut(container, series, colors, centerLabel) {
        if (!container) return;
        const total = series.values.reduce((sum, value) => sum + value, 0);
        if (!total) {
            container.innerHTML = '<p class="chart-note">No checksum data available.</p>';
            return;
        }

        let start = 0;
        const segments = series.values.map((value, index) => {
            const angle = (value / total) * 360;
            const end = start + angle;
            const segment = `${colors[index]} ${start.toFixed(2)}deg ${end.toFixed(2)}deg`;
            start = end;
            return segment;
        }).join(", ");

        const legend = series.labels.map((label, index) => {
            const value = series.values[index];
            const pct = ((value / total) * 100).toFixed(2);
            return `
                <div class="legend-row">
                    <span class="legend-swatch" style="background:${colors[index]}"></span>
                    <span>${escapeHtml(label)}: ${value} (${pct}%)</span>
                </div>
            `;
        }).join("");

        container.innerHTML = `
            <div class="donut-wrap">
                <div class="donut-ring" style="background: conic-gradient(${segments})">
                    <div class="donut-center">${centerLabel}<br>${total}</div>
                </div>
                <div class="legend">${legend}</div>
            </div>
        `;
    }

    function renderBars(container, series, color, unit) {
        if (!container) return;
        const max = Math.max(...series.values, 0);
        if (!max) {
            container.innerHTML = '<p class="chart-note">No chartable values in this view.</p>';
            return;
        }

        const rows = series.labels.map((label, index) => {
            const value = series.values[index];
            const width = max > 0 ? Math.max((value / max) * 100, 1) : 0;
            const suffix = unit === "%" ? `${value.toFixed(2)}%` : `${value} ${unit}`;
            return `
                <div class="bar-row">
                    <div class="bar-meta">
                        <span>${escapeHtml(label)}</span>
                        <strong>${suffix}</strong>
                    </div>
                    <div class="bar-track">
                        <div class="bar-fill" style="width:${width}%; background:${color};"></div>
                    </div>
                </div>
            `;
        }).join("");

        container.innerHTML = `<div class="bar-chart">${rows}</div>`;
    }

    function escapeHtml(value) {
        return String(value)
            .replaceAll("&", "&amp;")
            .replaceAll("<", "&lt;")
            .replaceAll(">", "&gt;")
            .replaceAll('"', "&quot;");
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", initCharts);
    } else {
        initCharts();
    }
})();
