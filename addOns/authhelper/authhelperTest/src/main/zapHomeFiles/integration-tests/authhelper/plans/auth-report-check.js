// Checks the auth report written by an auth report plan, shared by those plans.
// The report is written next to the plan, with the same name, which is found from the running plan
// whose script job is running, so other plans running at the same time are ignored.
// The expectations are read from the plan's vars, all optional, lists are comma separated:
//   checkSite         - the site of the report.
//   checkAuth         - "true" or "false", the expected auth summary item, if not set there must be none.
//   checkItems        - other summary items which must be present and have passed.
//   checkValueItems   - summary items which must be present and have a value greater than zero.
//   checkReasons      - failure reasons which must be present, there must be none if the auth passed.
//   checkAfEnv        - strings which the AF env must contain, it must always contain the context name.
//   checkStats        - stats which must be greater than zero, "key" for global or "key@site" for site stats.
//   checkDomain       - a domain which must be accessed and not be out of scope.
//   checkMethod       - the authentication method of the diagnostics, if set they must be present.
//   checkUser         - the user of the diagnostics.
//   checkSteps        - the exact steps of the diagnostics, in order, required if checkMethod is set.
//   checkRequests     - request line prefixes, each must be in a message of the diagnostics.
//   checkResponses    - "<request line prefix>=<status code>", each must be in a message of the diagnostics.
//   checkIndicators   - "<request line prefix>=<logged in match>|<logged out match>", each must be in a message of the
//                       diagnostics, in the plan's context, with those matches ("true", "false" or "null").
//   checkScript       - a string which the script of the diagnostics must contain.
//   checkScreenshots  - "true" if a step of the diagnostics must have a screenshot.
// The diagnostics checked are the last ones of the plan's context.
var Files = Java.type("java.nio.file.Files");
var File = Java.type("java.io.File");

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
      var status = " " + check.substring(sep + 1);
      var found = requests.some(function (r) {
        return (
          r.requestHeader.indexOf(prefix) === 0 &&
          r.responseHeader.split("\r\n")[0].indexOf(status) !== -1
        );
      });
      if (!found) {
        errors.push(
          "No diagnostics request starting with: " +
            prefix +
            " with response status" +
            status,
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

if (errors.length > 0) {
  throw new Error(errors.join("; "));
}
