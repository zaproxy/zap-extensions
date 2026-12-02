// Checks the auth report written by a verify-fails plan, shared by those plans.
// The report is written next to the plan, with the same name, which is found from the running plan.
var Files = Java.type("java.nio.file.Files");
var File = Java.type("java.io.File");

var extAutomation = control
  .getExtensionLoader()
  .getExtension("ExtensionAutomation");
var plan = null;
extAutomation.getRunningPlans().forEach(function (p) {
  if (
    p.getFile() !== null &&
    p.getFile().getName().indexOf("verify-fails-") === 0
  ) {
    plan = p;
  }
});
if (plan === null) {
  throw new Error("Running verify-fails plan not found");
}
var reportName = plan
  .getFile()
  .getName()
  .replace(/\.yaml$/, ".json");
var reportFile = new File(plan.getFile().getParentFile(), reportName);
if (!reportFile.exists()) {
  throw new Error("Auth report not found: " + reportFile);
}
var report = JSON.parse(Files.readString(reportFile.toPath()));
var errors = [];

var auth = report.summaryItems.filter(function (i) {
  return i.key === "auth.summary.auth";
})[0];
if (!auth || auth.passed !== false) {
  errors.push("The auth summary item should have failed");
}

var reasons = (report.failureReasons || []).map(function (r) {
  return r.key;
});
if (reasons.indexOf("auth.failure.verif_failed") === -1) {
  errors.push(
    "Missing failure reason auth.failure.verif_failed, got " + reasons,
  );
}

// Only the failed attempt is retained, its last step is the failed verification, with the poll request.
if (report.diagnostics.length < 1) {
  errors.push("No diagnostics retained");
} else {
  var steps = report.diagnostics[report.diagnostics.length - 1].steps;
  var last = steps[steps.length - 1];
  if (last.description.indexOf("Unauthenticated") === -1) {
    errors.push(
      "The last step should be the unauthenticated one: " + last.description,
    );
  }
  if (last.messages.length < 1) {
    errors.push("The last step has no requests");
  }
}
if (errors.length > 0) {
  throw new Error(errors.join("; "));
}
