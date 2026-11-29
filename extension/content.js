// Runs on the mock portal page. Reports the complaint the officer has open
// (the page exposes it as data-cybertrace-case-id) to the extension.
(() => {
  let last = null;
  function report() {
    const node = document.querySelector("[data-cybertrace-case-id]");
    const caseId = node ? node.dataset.cybertraceCaseId : "";
    if (!caseId || caseId === last) return;
    last = caseId;
    chrome.runtime.sendMessage({
      type: "case-selected", caseId, complaintNo: node.dataset.complaintNo || "", origin: location.origin,
    }).catch(() => {});
  }
  new MutationObserver(report).observe(document.body, {
    subtree: true, attributes: true, attributeFilter: ["data-cybertrace-case-id"],
  });
  report();
})();
