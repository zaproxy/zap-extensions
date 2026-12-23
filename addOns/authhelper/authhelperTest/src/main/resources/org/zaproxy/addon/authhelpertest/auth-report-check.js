// Checks the auth report written by a plan, shared by the plans of the authhelperTest add-on and other
// test add-ons, which add it to ZAP as the standalone script "auth-report-check", run by name.
// The report is written next to the plan, with the same name, which is found from the running plan
// whose script job is running, so other plans running at the same time are ignored.
// The expectations are read from the plan's vars, all optional, lists are comma separated:
//   checkSite         - the site of the report.
//   checkAuth         - "true" or "false", the expected auth summary item, if not set there must be none.
//   checkItems        - other summary items which must be present and have passed.
//   checkValueItems   - summary items which must be present and have a value greater than zero.
//   checkValues       - "<summary item>=<value>", each summary item must be present and have exactly the value.
//   checkReasons      - failure reasons which must be present, there must be none if the auth passed.
//   checkAfEnv        - strings which the AF env must contain, it must always contain the context name.
//   checkStats        - stats which must be greater than zero, "key" for global or "key@site" for site stats.
//   checkDomain       - a domain which must be accessed and not be out of scope.
//   checkMethod       - the authentication method of the diagnostics, if set they must be present.
//   checkUser         - the user of the diagnostics.
//   checkSteps        - the exact steps of the diagnostics, in order, required if checkMethod is set.
//   checkRequests     - request line prefixes, each must be in a message of the diagnostics.
//   checkResponses    - "<request line prefix>=<status code>", each must be in a message of the diagnostics.
//   checkResponseBodies - "<request line prefix>~<text>", each must be in a message of the diagnostics
//                       whose response body contains the text (no commas), e.g. the reason of a send failure.
//   checkIndicators   - "<request line prefix>=<logged in match>|<logged out match>", each must be in a message of the
//                       diagnostics, in the plan's context, with those matches ("true", "false" or "null").
//   checkMessages     - the exact messages of the diagnostics to checkSite (or all if not set), in order,
//                       each "<method> <url>=<status code>[+auth|-auth][@<initiator>]", where +auth/-auth
//                       is whether the request has the Authorization header, both optional.
//   checkScript       - a string which the script of the diagnostics must contain.
//   checkScreenshots  - "true" if a step of the diagnostics must have a screenshot.
//   checkAiAuth       - "true" or "false", whether the AI Assisted Authentication must succeed, checking its stats
//                       and diagnostics: the turn and action steps, with screenshots and no errors, and one LLM
//                       message per turn, the last turn being SUCCESS or FAILURE, and the generated script only
//                       when successful. When it fails, each failed AI login must be a stats.auth.failure.
//   checkAiSecret     - a text (e.g. the password) which must never be in the LLM messages, required with checkAiAuth.
//   checkAiScript     - a string which the generated script must contain, when the AI auth succeeds.
//   checkAiAuthRequest - a request line prefix, the authentication message of the generated script's diagnostics.
//   checkAiVerifRequest - a request line prefix, the verified message of the generated script's diagnostics.
// The diagnostics checked are the last ones of the plan's context, except for checkAiAuth.
var Files = Java.type("java.nio.file.Files");
var File = Java.type("java.io.File");
// A checkMessages entry, and the description of a message.
// The initiator is negative if not known.
var MESSAGE_ENTRY = /^(\S+ \S+=\d+)([+-]auth)?(?:@(-?\d+))?$/;

var plan = null;
control
  .getExtensionLoader()
  .getExtension("ExtensionAutomation")
  .getRunningPlans()
  .forEach(function (p) {
    p.getJobs().forEach(function (job) {
      if (job.getType() === "script" && String(job.getStatus()) === "RUNNING") {
        plan = p;
      }
    });
  });
if (plan === null) {
  throw new Error("No running plan with a running script job found");
}
var vars = plan.getEnv().getData().getVars();
var contextName = plan.getEnv().getDefaultContext().getName();

function getVar(name) {
  var value = vars.get(name);
  return value === null || value === undefined ? "" : String(value).trim();
}

function getList(name) {
  var value = getVar(name);
  return value === ""
    ? []
    : value.split(",").map(function (v) {
        return v.trim();
      });
}

var reportFile = new File(
  plan.getFile().getParentFile(),
  plan
    .getFile()
    .getName()
    .replace(/\.ya?ml$/, ".json"),
);
if (!reportFile.exists()) {
  throw new Error("Auth report not found: " + reportFile);
}
var report = JSON.parse(Files.readString(reportFile.toPath()));
var errors = [];

function findSummaryItem(key) {
  return report.summaryItems.filter(function (i) {
    return i.key === "auth.summary." + key;
  })[0];
}

// Summary
var site = getVar("checkSite");
if (site !== "" && report.site !== site) {
  errors.push("Site " + report.site + ", expected " + site);
}

var auth = findSummaryItem("auth");
var expectedAuth = getVar("checkAuth");
if (expectedAuth === "") {
  if (auth) {
    errors.push("Unexpected auth summary item, passed=" + auth.passed);
  }
} else if (!auth) {
  errors.push("Missing auth summary item");
} else if (String(auth.passed) !== expectedAuth) {
  errors.push(
    "Auth summary item passed=" + auth.passed + ", expected " + expectedAuth,
  );
}

getList("checkItems").forEach(function (key) {
  var item = findSummaryItem(key);
  if (!item) {
    errors.push("Missing summary item " + key);
  } else if (item.passed !== true) {
    errors.push("Summary item " + key + " passed=" + item.passed);
  }
});

getList("checkValueItems").forEach(function (key) {
  var item = findSummaryItem(key);
  if (!item) {
    errors.push("Missing summary item " + key);
  } else if (!(item.value > 0)) {
    errors.push("Summary item " + key + " value=" + item.value);
  }
});

getList("checkValues").forEach(function (entry) {
  var sep = entry.lastIndexOf("=");
  var key = entry.substring(0, sep);
  var expected = entry.substring(sep + 1);
  var item = findSummaryItem(key);
  if (!item) {
    errors.push("Missing summary item " + key);
  } else if (String(item.value) !== expected) {
    errors.push(
      "Summary item " + key + " value=" + item.value + ", expected " + expected,
    );
  }
});

// Failure reasons
var reasons = (report.failureReasons || []).map(function (r) {
  return r.key;
});
if (expectedAuth === "true" && reasons.length > 0) {
  errors.push("Unexpected failure reasons " + reasons);
}
getList("checkReasons").forEach(function (key) {
  if (reasons.indexOf(key) === -1) {
    errors.push("Missing failure reason " + key + ", got [" + reasons + "]");
  }
});

// Plan errors and env
if ((report.afPlanErrors || []).length > 0) {
  errors.push("Unexpected AF plan errors " + report.afPlanErrors);
}
var afEnv = report.afEnv || "";
["name: " + contextName].concat(getList("checkAfEnv")).forEach(function (str) {
  if (afEnv.indexOf(str) === -1) {
    errors.push("AF env does not contain: " + str);
  }
});

// Statistics
getList("checkStats").forEach(function (stat) {
  var parts = stat.split("@");
  var found = (report.statistics || []).filter(function (s) {
    return (
      s.key === parts[0] &&
      (parts.length === 1 ? s.scope === "global" : s.site === parts[1])
    );
  })[0];
  if (!found) {
    errors.push("Missing statistic " + stat);
  } else if (!(found.value > 0)) {
    errors.push("Statistic " + stat + " value=" + found.value);
  }
});

// Domains
var domain = getVar("checkDomain");
if (domain !== "") {
  if ((report.domains || []).indexOf(domain) === -1) {
    errors.push("Domain " + domain + " not in [" + report.domains + "]");
  }
  if ((report.domainsOutOfScope || []).indexOf(domain) !== -1) {
    errors.push("Domain " + domain + " is out of scope");
  }
}

// Diagnostics
var method = getVar("checkMethod");
if (method !== "") {
  var diagnostics = (report.diagnostics || []).filter(function (d) {
    return d.context === contextName;
  });
  if (diagnostics.length === 0) {
    errors.push("No diagnostics for context " + contextName);
  } else {
    var diag = diagnostics[diagnostics.length - 1];
    if (diag.authenticationMethod !== method) {
      errors.push(
        "Diagnostics method " +
          diag.authenticationMethod +
          ", expected " +
          method,
      );
    }
    var user = getVar("checkUser");
    if (user !== "" && diag.user !== user) {
      errors.push("Diagnostics user " + diag.user + ", expected " + user);
    }
    var script = getVar("checkScript");
    if (script !== "" && String(diag.script).indexOf(script) === -1) {
      errors.push("Diagnostics script does not contain: " + script);
    }

    var steps = diag.steps || [];
    if (steps.length === 0) {
      errors.push("No diagnostics steps");
    }
    var descriptions = steps.map(function (s) {
      return s.description;
    });
    var expectedSteps = getList("checkSteps");
    if (expectedSteps.length === 0) {
      errors.push("No checkSteps var, the steps are required");
    } else if (descriptions.join(", ") !== expectedSteps.join(", ")) {
      errors.push(
        "Unexpected steps, expected [" +
          expectedSteps.join(", ") +
          "] got [" +
          descriptions.join(", ") +
          "]",
      );
    }

    var requests = [];
    steps.forEach(function (s) {
      (s.messages || []).forEach(function (m) {
        requests.push(m);
      });
    });
    getList("checkRequests").forEach(function (prefix) {
      var found = requests.some(function (r) {
        return r.requestHeader.indexOf(prefix) === 0;
      });
      if (!found) {
        errors.push("No diagnostics request starting with: " + prefix);
      }
    });
    getList("checkResponses").forEach(function (check) {
      var sep = check.lastIndexOf("=");
      if (sep === -1) {
        errors.push("Invalid checkResponses entry, no '=': " + check);
        return;
      }
      var prefix = check.substring(0, sep);
      var status = check.substring(sep + 1);
      var found = requests.some(function (r) {
        return r.requestHeader.indexOf(prefix) === 0 && getStatus(r) === status;
      });
      if (!found) {
        errors.push(
          "No diagnostics request starting with: " +
            prefix +
            " with response status " +
            status,
        );
      }
    });

    getList("checkResponseBodies").forEach(function (check) {
      var sep = check.indexOf("~");
      if (sep === -1) {
        errors.push("Invalid checkResponseBodies entry, no '~': " + check);
        return;
      }
      var prefix = check.substring(0, sep);
      var text = check.substring(sep + 1);
      var found = requests.some(function (r) {
        return (
          r.requestHeader.indexOf(prefix) === 0 &&
          String(r.responseBody || "").indexOf(text) !== -1
        );
      });
      if (!found) {
        errors.push(
          "No diagnostics request starting with: " +
            prefix +
            " with response body containing: " +
            text,
        );
      }
    });

    getList("checkIndicators").forEach(function (check) {
      var sep = check.lastIndexOf("=");
      var matches = check.substring(sep + 1).split("|");
      if (sep === -1 || matches.length !== 2) {
        errors.push("Invalid checkIndicators entry: " + check);
        return;
      }
      var prefix = check.substring(0, sep);
      var found = requests.some(function (r) {
        return (
          r.requestHeader.indexOf(prefix) === 0 &&
          r.context === contextName &&
          String(r.loggedInMatch) === matches[0].trim() &&
          String(r.loggedOutMatch) === matches[1].trim()
        );
      });
      if (!found) {
        errors.push(
          "No diagnostics request starting with: " +
            prefix +
            " in context " +
            contextName +
            " with indicator matches " +
            matches.join("|"),
        );
      }
    });

    checkMessages(requests);

    if (getVar("checkScreenshots") === "true") {
      var screenshots = steps.some(function (s) {
        return s.screenshot;
      });
      if (!screenshots) {
        errors.push("No diagnostics screenshots");
      }
    }
  }
}

// The status code of the response of the given diagnostics message.
function getStatus(msg) {
  return msg.responseHeader.split("\r\n")[0].split(" ")[1];
}

// Describes the given diagnostics message in the format of the checkMessages entries.
function describeMessage(msg) {
  var requestLine = msg.requestHeader.split("\r\n")[0].split(" ");
  var auth = /\r\nAuthorization:/i.test(msg.requestHeader) ? "+auth" : "-auth";
  return (
    requestLine[0] +
    " " +
    requestLine[1] +
    "=" +
    getStatus(msg) +
    auth +
    "@" +
    msg.initiator
  );
}

// Tells if the description of a message matches the given checkMessages entry, whose header and
// initiator parts are optional.
function matchesMessage(description, entry) {
  var expected = MESSAGE_ENTRY.exec(entry);
  var actual = MESSAGE_ENTRY.exec(description);
  return (
    expected[1] === actual[1] &&
    (expected[2] === undefined || expected[2] === actual[2]) &&
    (expected[3] === undefined || expected[3] === actual[3])
  );
}

function checkMessages(messages) {
  var expected = getList("checkMessages");
  if (expected.length === 0) {
    return;
  }
  var invalid = expected.filter(function (entry) {
    return !MESSAGE_ENTRY.test(entry);
  });
  if (invalid.length > 0) {
    errors.push("Invalid checkMessages entries: " + invalid.join(", "));
    return;
  }
  var site = getVar("checkSite");
  var actual = messages
    .filter(function (m) {
      return (
        site === "" || m.requestHeader.split(" ")[1].indexOf(site + "/") === 0
      );
    })
    .map(describeMessage);
  var matches =
    actual.length === expected.length &&
    actual.every(function (description, i) {
      return matchesMessage(description, expected[i]);
    });
  if (!matches) {
    errors.push(
      "Unexpected diagnostics messages, expected [" +
        expected.join(", ") +
        "] got [" +
        actual.join(", ") +
        "]",
    );
  }
}

// AI Assisted Authentication
var LLM_EXCHANGE_INITIATOR = 1000;

function getStat(key) {
  var found = (report.statistics || []).filter(function (s) {
    return s.key === key;
  })[0];
  return found ? found.value : 0;
}

function getHeader(headers, name) {
  var prefix = name.toLowerCase() + ":";
  var line = headers.split(/\r?\n/).filter(function (l) {
    return l.toLowerCase().indexOf(prefix) === 0;
  })[0];
  return line !== undefined ? line.substring(prefix.length).trim() : null;
}

function getDiagnostics(authMethod) {
  return (report.diagnostics || []).filter(function (d) {
    return d.context === contextName && d.authenticationMethod === authMethod;
  })[0];
}

function checkAiAuth() {
  var expected = getVar("checkAiAuth");
  if (expected === "") {
    return;
  }
  var expectSuccess = expected === "true";
  var secret = getVar("checkAiSecret");
  if (secret === "") {
    errors.push("No checkAiSecret var, required with checkAiAuth");
  }

  // A failed login is retried, so it can fail more than once.
  var succeeded = getStat("stats.auth.ai.succeeded");
  var failed = getStat("stats.auth.ai.failed");
  if (
    expectSuccess
      ? succeeded !== 1 || failed !== 0
      : succeeded !== 0 || failed < 1
  ) {
    errors.push(
      "AI auth succeeded=" +
        succeeded +
        " failed=" +
        failed +
        ", expected " +
        (expectSuccess
          ? "1 success and no failures"
          : "failures and no successes"),
    );
  }
  // The report only gives failure reasons for Browser and Client Script Based Authentication.
  if (!expectSuccess && getStat("stats.auth.failure") !== failed) {
    errors.push(
      "Expected a stats.auth.failure for each failed AI login, got " +
        getStat("stats.auth.failure"),
    );
  }

  var diag = getDiagnostics("AI Assisted Authentication");
  if (!diag) {
    errors.push(
      "No AI Assisted Authentication diagnostics for context " + contextName,
    );
    return;
  }
  var steps = diag.steps || [];
  var turnSteps = steps.filter(function (s) {
    return /^AI Turn \d+: /.test(s.description);
  });
  var actionSteps = steps.filter(function (s) {
    return /^AI Action \(\d+\.\d+\)/.test(s.description);
  });
  // The multi-step login has 3 pages, then the home page or the login page again.
  if (turnSteps.length < 4 || actionSteps.length < 3) {
    errors.push(
      "Expected at least 4 turn and 3 action steps, got " +
        turnSteps.length +
        " and " +
        actionSteps.length,
    );
  }
  steps.forEach(function (s) {
    if (
      s.description === "Error" ||
      s.description.indexOf(") Failed: ") !== -1
    ) {
      errors.push("Unexpected AI step: " + s.description);
    }
  });
  turnSteps.concat(actionSteps).forEach(function (s) {
    if (!s.screenshot) {
      errors.push("Missing screenshot in AI step: " + s.description);
    }
  });
  if (
    !actionSteps.some(function (s) {
      return s.webElement;
    })
  ) {
    errors.push("No AI action step has the element it was performed on");
  }

  turnSteps.forEach(function (s, i) {
    checkLlmMessage(s, i + 1, secret);
  });

  var lastTurn = turnSteps[turnSteps.length - 1];
  var finalState = expectSuccess ? "SUCCESS" : "FAILURE";
  if (!lastTurn || !lastTurn.description.endsWith(": " + finalState)) {
    errors.push(
      "Last AI turn should be " +
        finalState +
        ": " +
        (lastTurn ? lastTurn.description : "none"),
    );
  }

  var scriptSteps = steps.filter(function (s) {
    return /^AI Script Generated: /.test(s.description);
  });
  if (!expectSuccess) {
    if (scriptSteps.length > 0 || diag.script) {
      errors.push("Unexpected generated script in the AI diagnostics");
    }
    return;
  }
  if (scriptSteps.length !== 1) {
    errors.push(
      "Expected 1 AI script generated step, got " + scriptSteps.length,
    );
  }
  var script = getVar("checkAiScript");
  if (!diag.script || (script !== "" && diag.script.indexOf(script) === -1)) {
    errors.push("Generated script missing or does not contain: " + script);
  }
  // The generated script logs in straight away.
  var scriptDiag = getDiagnostics("Client Script Authentication");
  checkStepRequest(
    scriptDiag,
    "Authentication With Primary Message",
    getVar("checkAiAuthRequest"),
  );
  checkStepRequest(
    scriptDiag,
    "Authenticated Message",
    getVar("checkAiVerifRequest"),
  );
}

// Checks the LLM message of the given AI turn step.
function checkLlmMessage(step, turn, secret) {
  var llmMessages = (step.messages || []).filter(function (m) {
    return m.initiator === LLM_EXCHANGE_INITIATOR;
  });
  if (llmMessages.length !== 1) {
    errors.push(
      "Expected 1 LLM message in step '" +
        step.description +
        "', got " +
        llmMessages.length,
    );
    return;
  }
  var m = llmMessages[0];
  var problems = [];
  if (getHeader(m.requestHeader, "X-ZAP-LLM-Turn") !== String(turn)) {
    problems.push("not for turn " + turn);
  }
  if (m.requestHeader.indexOf("POST http") !== 0) {
    problems.push("not sent to the LLM provider");
  }
  if (getHeader(m.requestHeader, "X-ZAP-Synthetic") !== "llm-exchange") {
    problems.push("no X-ZAP-Synthetic header");
  }
  if (
    getHeader(m.requestHeader, "Content-Type") !== "text/plain; charset=UTF-8"
  ) {
    problems.push("request not plain text");
  }
  if (
    m.requestBody.indexOf("=== SYSTEM ===") === -1 ||
    m.requestBody.indexOf("=== USER ===") === -1
  ) {
    problems.push("missing prompts");
  }
  if (m.requestBody.indexOf("{{password}}") === -1) {
    problems.push("missing credential placeholder");
  }
  if (
    secret !== "" &&
    (m.requestBody.indexOf(secret) !== -1 ||
      m.responseBody.indexOf(secret) !== -1)
  ) {
    problems.push("contains the checkAiSecret");
  }
  if (m.responseHeader.indexOf(" 200 OK") === -1) {
    problems.push("LLM call failed: " + m.responseHeader.split("\r\n")[0]);
  }
  if (
    getHeader(m.responseHeader, "X-ZAP-LLM-State") !==
    step.description.replace(/^AI Turn \d+: /, "")
  ) {
    problems.push("state header does not match");
  }
  if (m.responseBody.indexOf('"state"') === -1) {
    problems.push("missing LLM reply");
  }
  if (problems.length > 0) {
    errors.push(
      "LLM message of step '" + step.description + "': " + problems.join(", "),
    );
  }
}

// Checks the first message of the step with the given description starts with the given prefix.
function checkStepRequest(diag, description, prefix) {
  if (prefix === "") {
    return;
  }
  var step = (diag ? diag.steps || [] : []).filter(function (s) {
    return s.description === description;
  })[0];
  var requestLine =
    step && step.messages && step.messages.length > 0
      ? step.messages[0].requestHeader.split(/\r?\n/)[0]
      : "none";
  if (requestLine.indexOf(prefix) !== 0) {
    errors.push(
      "Step '" +
        description +
        "' request " +
        requestLine +
        ", expected " +
        prefix,
    );
  }
}

checkAiAuth();

if (errors.length > 0) {
  throw new Error(errors.join("; "));
}
