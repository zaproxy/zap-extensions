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

// The browser makes a varying number of requests, so only check that there were successful
// connections and no failed ones.
function connectionItem(name) {
  return report.summaryItems.filter(function (i) {
    return i.key === "auth.summary." + name;
  })[0];
}
var successes = connectionItem("connection_successes");
if (!successes || !(successes.value > 0)) {
  errors.push(
    "Expected connection successes, got " + (successes && successes.value),
  );
}
var failures = connectionItem("connection_failures");
if (!failures || failures.value !== 0) {
  errors.push(
    "Expected no connection failures, got " + (failures && failures.value),
  );
}

// The failed attempt is retained, its last step is the failed verification, with the poll request.
// With only the failures retained that is the last step with a screenshot (the error step), the
// step before the verification and the verification. With the diagnostics turned on in the
// authentication method all of the steps are.
// The rolling mode also retains all of the steps.
var detailed =
  plan.getFile().getName() === "verify-fails-auth-diags.yaml" ||
  plan.getFile().getName() === "verify-fails-after-3-rolling.yaml";
var expectedSteps = detailed
  ? [
      "URL Accessed",
      "Auto Fill Username",
      "Auto Fill Password",
      "Auto Return",
      "Finished Steps",
      "Authentication With Primary Message",
      "Authentication Session Update",
      "Unauthenticated Message",
    ]
  : [
      "Finished Steps",
      "Authentication Session Update",
      "Unauthenticated Message",
    ];
if (
  plan.getFile().getName() === "verify-fails-after-3-rolling.yaml" &&
  report.diagnostics.length > 2
) {
  errors.push(
    "More failures retained than the rolling count, got " +
      report.diagnostics.length,
  );
}
if (report.diagnostics.length < 1) {
  errors.push("No diagnostics retained");
} else {
  var steps = report.diagnostics[report.diagnostics.length - 1].steps;
  var descriptions = steps.map(function (s) {
    return s.description;
  });
  if (descriptions.join(", ") !== expectedSteps.join(", ")) {
    errors.push(
      "Unexpected steps, expected [" +
        expectedSteps.join(", ") +
        "] got [" +
        descriptions.join(", ") +
        "]",
    );
  }
  // The screenshots are in the report by default (diagnosticsscreenshots section), the error step
  // is the last one with a screenshot.
  if (detailed) {
    // All of the browser steps are retained, with their screenshots.
    steps.slice(0, 5).forEach(function (s) {
      if (!s.screenshot) {
        errors.push("Step " + s.description + " has no screenshot");
      }
    });
  } else {
    if (!steps[0].screenshot) {
      errors.push(
        "The error step (" + steps[0].description + ") has no screenshot",
      );
    }
  }
  var last = steps[steps.length - 1];
  var polls = last.messages.filter(function (m) {
    return (
      m.requestHeader.indexOf(
        "GET http://localhost:9091/auth/verify-fails/user",
      ) === 0
    );
  });
  if (polls.length !== 1) {
    errors.push(
      "The last step should have the verification request once, got " +
        polls.length,
    );
  }
}
if (errors.length > 0) {
  throw new Error(errors.join("; "));
}
