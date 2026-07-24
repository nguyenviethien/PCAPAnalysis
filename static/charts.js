(function () {
    function initPacketViewer() {
        const viewer = document.querySelector("[data-packet-viewer]");
        if (!viewer) return;

        const packetsUrl = viewer.dataset.packetsUrl;
        const pageSize = Number(viewer.dataset.pageSize || 30);
        const rows = viewer.querySelector("[data-packet-rows]");
        const loadMoreButton = viewer.querySelector("[data-load-more]");
        const state = viewer.querySelector("[data-viewer-state]");
        const detailEmpty = viewer.querySelector("[data-detail-empty]");
        const detailPanel = viewer.querySelector("[data-detail-panel]");
        const detailTitle = viewer.querySelector("[data-detail-title]");
        const detailMeta = viewer.querySelector("[data-detail-meta]");
        const detailJson = viewer.querySelector("[data-detail-json]");

        let nextOffset = 0;
        let isLoading = false;
        const details = new Map();

        async function loadNextPage() {
            if (isLoading) return;
            isLoading = true;
            loadMoreButton.disabled = true;
            state.textContent = "Dang tai packet...";

            try {
                const url = new URL(packetsUrl, window.location.origin);
                url.searchParams.set("offset", String(nextOffset));
                url.searchParams.set("limit", String(pageSize));
                const response = await fetch(url);
                if (!response.ok) throw new Error(`HTTP ${response.status}`);

                const payload = await response.json();
                appendRows(payload.packets);
                nextOffset = payload.next_offset;
                loadMoreButton.disabled = !payload.has_more;
                loadMoreButton.textContent = payload.has_more ? "Load more" : "Da tai het packet";
                state.textContent = payload.packets.length
                    ? `Da tai ${nextOffset} packet${payload.has_more ? "" : " (het file)"}`
                    : "Khong co packet nao de hien thi.";
            } catch (error) {
                state.textContent = `Khong tai duoc packet: ${error.message}`;
                loadMoreButton.disabled = false;
            } finally {
                isLoading = false;
            }
        }

        function appendRows(packets) {
            const fragment = document.createDocumentFragment();
            packets.forEach((packet) => {
                details.set(packet.number, packet.detail);
                const row = document.createElement("tr");
                row.dataset.packetNumber = String(packet.number);
                row.innerHTML = `
                    <td>${packet.number}</td>
                    <td>+${escapeHtml(packet.time_offset_ms)} ms</td>
                    <td>${escapeHtml(packet.protocol)}</td>
                    <td>${escapeHtml(packet.source)}</td>
                    <td>${escapeHtml(packet.destination)}</td>
                    <td>${escapeHtml(packet.length_bytes)}</td>
                    <td>${escapeHtml(packet.summary)}</td>
                `;
                row.addEventListener("click", () => selectPacket(row, packet.number));
                fragment.appendChild(row);
            });
            rows.appendChild(fragment);
        }

        function selectPacket(row, packetNumber) {
            rows.querySelectorAll(".is-selected").forEach((item) => item.classList.remove("is-selected"));
            row.classList.add("is-selected");

            const detail = details.get(packetNumber);
            detailEmpty.hidden = true;
            detailPanel.hidden = false;
            detailTitle.textContent = `Packet #${packetNumber}`;
            detailMeta.innerHTML = `
                <div><span>Timestamp</span>${escapeHtml(detail.timestamp)}</div>
                <div><span>Offset</span>+${escapeHtml(detail.time_offset_ms)} ms</div>
                <div><span>Length</span>${escapeHtml(detail.length_bytes)} bytes</div>
                <div><span>Transport</span>${escapeHtml(detail.endpoint.transport || "-")}</div>
            `;
            detailJson.textContent = JSON.stringify(detail, null, 2);
        }

        loadMoreButton.addEventListener("click", loadNextPage);
        loadNextPage();
    }

    function escapeHtml(value) {
        return String(value)
            .replaceAll("&", "&amp;")
            .replaceAll("<", "&lt;")
            .replaceAll(">", "&gt;")
            .replaceAll('"', "&quot;");
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", initPacketViewer);
    } else {
        initPacketViewer();
    }
})();
