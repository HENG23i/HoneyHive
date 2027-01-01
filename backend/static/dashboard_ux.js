
/*
 * HoneyHive Dashboard UX Enhancement
 *
 * Adds collapsible sections and bounded table scrolling.
 * Preserves existing Flask APIs, tables and event handlers.
 */

(function () {
    "use strict";

    function enhanceDashboard() {
        const headings = Array.from(
            document.querySelectorAll("body > h2")
        );

        // Convert each main dashboard section into
        // an independently collapsible panel.
        for (let i = 0; i < headings.length; i++) {
            const heading = headings[i];
            const title = heading.textContent.trim();

            const panel = document.createElement("details");
            panel.className = "hh-panel";

            // Keep Attack Logs visible initially.
            panel.open = title === "Attack Log Table";

            const summary = document.createElement("summary");
            summary.textContent = title;

            heading.parentNode.insertBefore(panel, heading);

            panel.appendChild(summary);
            heading.remove();

            // Move the section contents into the panel
            // until the next heading or script.
            while (panel.nextSibling) {
                const node = panel.nextSibling;

                if (
                    node.nodeType === Node.ELEMENT_NODE &&
                    (node.tagName === "H2" ||
                     node.tagName === "SCRIPT")
                ) {
                    break;
                }

                panel.appendChild(node);
            }
        }

        // Make long tables scroll inside their own panels.
        document.querySelectorAll(
            ".hh-panel table"
        ).forEach(table => {
            const wrapper = document.createElement("div");
            wrapper.className = "hh-table-scroll";

            table.parentNode.insertBefore(wrapper, table);
            wrapper.appendChild(table);
        });

        const style = document.createElement("style");

        style.textContent = `
            .hh-panel {
                background: #ffffff;
                border: 1px solid #dce2ea;
                border-radius: 12px;
                margin: 16px 0;
                padding: 0 16px;
                box-shadow: 0 2px 6px rgba(0,0,0,.04);
            }

            .hh-panel > summary {
                cursor: pointer;
                padding: 18px 6px;
                font-size: 19px;
                font-weight: 700;
                color: #17253a;
            }

            .hh-panel > summary:hover {
                color: #2563eb;
            }

            .hh-panel[open] {
                padding-bottom: 18px;
            }

            .hh-table-scroll {
                max-height: 420px;
                overflow: auto;
                border: 1px solid #dce2ea;
                border-radius: 8px;
                margin-top: 12px;
            }

            .hh-table-scroll table {
                margin-top: 0;
                min-width: 760px;
            }

            .hh-table-scroll th {
                position: sticky;
                top: 0;
                z-index: 2;
                background: #111827;
                color: white;
            }

            .hh-table-scroll tbody tr:hover {
                background: #f1f5f9;
            }

            .hh-panel button:disabled {
                opacity: .55;
                cursor: not-allowed;
            }

            @media (max-width: 768px) {
                .hh-panel {
                    padding-left: 10px;
                    padding-right: 10px;
                }

                .hh-panel > summary {
                    font-size: 16px;
                }
            }
        `;

        document.head.appendChild(style);

        console.log("HoneyHive UX enhancements loaded.");
    }

    if (document.readyState === "loading") {
        document.addEventListener(
            "DOMContentLoaded",
            enhanceDashboard
        );
    } else {
        enhanceDashboard();
    }
})();

