(function () {
  "use strict";

  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      var message = form.getAttribute("data-confirm");
      if (message && !window.confirm(message)) {
        event.preventDefault();
      }
    });
  });

  var refreshBtn = document.querySelector("[data-refresh-audit]");
  var auditBody = document.getElementById("live-audit-tbody");

  if (refreshBtn && auditBody) {
    refreshBtn.addEventListener("click", function () {
      var apiUrl = refreshBtn.getAttribute("data-api-url");
      if (!apiUrl) {
        return;
      }
      refreshBtn.disabled = true;
      refreshBtn.textContent = "Refreshing...";

      fetch(apiUrl, { headers: { Accept: "application/json" } })
        .then(function (resp) {
          if (!resp.ok) {
            throw new Error("HTTP " + resp.status);
          }
          return resp.json();
        })
        .then(function (payload) {
          auditBody.textContent = "";
          var rows = payload.logs || [];
          if (!rows.length) {
            var emptyTr = document.createElement("tr");
            var emptyTd = document.createElement("td");
            emptyTd.colSpan = 6;
            emptyTd.className = "muted";
            emptyTd.textContent = "No audit events recorded yet.";
            emptyTr.appendChild(emptyTd);
            auditBody.appendChild(emptyTr);
            return;
          }

          rows.forEach(function (row) {
            var tr = document.createElement("tr");

            var tdTime = document.createElement("td");
            tdTime.textContent = row.created_at || "-";
            tr.appendChild(tdTime);

            var tdActor = document.createElement("td");
            var codeActor = document.createElement("code");
            codeActor.textContent = row.actor_handle || "SYSTEM";
            tdActor.appendChild(codeActor);
            if (row.actor_role) {
              tdActor.appendChild(document.createTextNode(" (" + row.actor_role + ")"));
            }
            tr.appendChild(tdActor);

            var tdAction = document.createElement("td");
            var badge = document.createElement("span");
            badge.className = "badge action-" + row.action;
            badge.textContent = row.action;
            tdAction.appendChild(badge);
            tr.appendChild(tdAction);

            var tdEntity = document.createElement("td");
            tdEntity.textContent = row.entity_id
              ? row.entity_type + " #" + row.entity_id
              : row.entity_type;
            tr.appendChild(tdEntity);

            var tdSummary = document.createElement("td");
            tdSummary.textContent = row.summary || "";
            tr.appendChild(tdSummary);

            var tdIp = document.createElement("td");
            tdIp.textContent = row.ip_address || "-";
            tr.appendChild(tdIp);

            auditBody.appendChild(tr);
          });
        })
        .catch(function () {
          refreshBtn.textContent = "Refresh Failed";
        })
        .finally(function () {
          refreshBtn.disabled = false;
          if (refreshBtn.textContent === "Refreshing...") {
            refreshBtn.textContent = "Refresh Live";
          }
        });
    });
  }
})();
