// Opens the side panel from the toolbar icon and relays which complaint is open in the portal.
chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});

chrome.runtime.onMessage.addListener((msg, sender) => {
  if (msg && msg.type === "case-selected" && sender.tab) {
    chrome.storage.session.set({
      currentCase: { caseId: msg.caseId, complaintNo: msg.complaintNo, origin: msg.origin, tabId: sender.tab.id },
    });
  }
});
