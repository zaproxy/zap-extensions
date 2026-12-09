// auth-report-script: logs in to the auth-report test app, used by the script authentication report plans.
// Posts the credentials as JSON to the login URL, the response contains the access token
// which is used by the header based session management.

var URI = Java.type("org.apache.commons.httpclient.URI");
var HttpRequestHeader = Java.type(
  "org.parosproxy.paros.network.HttpRequestHeader",
);
var HttpHeader = Java.type("org.parosproxy.paros.network.HttpHeader");

function authenticate(helper, paramsValues, credentials) {
  var msg = helper.prepareMessage();
  msg.setRequestHeader(
    new HttpRequestHeader(
      HttpRequestHeader.POST,
      new URI(paramsValues.get("loginUrl"), false),
      HttpHeader.HTTP11,
    ),
  );
  msg.getRequestHeader().setHeader(HttpHeader.CONTENT_TYPE, "application/json");
  msg.setRequestBody(
    JSON.stringify({
      user: String(credentials.getParam("username")),
      password: String(credentials.getParam("password")),
    }),
  );
  msg.getRequestHeader().setContentLength(msg.getRequestBody().length());
  helper.sendAndReceive(msg);
  return msg;
}

function getRequiredParamsNames() {
  return ["loginUrl"];
}

function getOptionalParamsNames() {
  return [];
}

function getCredentialsParamsNames() {
  return ["username", "password"];
}
