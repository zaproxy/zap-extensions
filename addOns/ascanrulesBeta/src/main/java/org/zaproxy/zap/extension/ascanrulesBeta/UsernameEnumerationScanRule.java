/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2012 The ZAP Development Team
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.zaproxy.zap.extension.ascanrulesBeta;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.TreeSet;
import org.apache.commons.httpclient.URI;
import org.apache.commons.lang3.RandomStringUtils;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.core.scanner.AbstractAppPlugin;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.core.scanner.Category;
import org.parosproxy.paros.network.HtmlParameter;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpStatusCode;
import org.zaproxy.addon.commonlib.CommonAlertTag;
import org.zaproxy.addon.commonlib.PolicyTag;
import org.zaproxy.addon.commonlib.http.ComparableResponse;
import org.zaproxy.addon.commonlib.http.HttpFieldsNames;
import org.zaproxy.zap.authentication.FormBasedAuthenticationMethodType.FormBasedAuthenticationMethod;
import org.zaproxy.zap.extension.authentication.ExtensionAuthentication;
import org.zaproxy.zap.model.Context;

/**
 * The UsernameEnumerationScanRule identifies vulnerabilities with the login page or "forgot
 * password" page. It identifies urls where the page results depend on whether the username supplied
 * is valid or invalid using a differentiation based approach
 *
 * <p>TODO: how to avoid false positives on the password field?
 *
 * @author 70pointer
 */
public class UsernameEnumerationScanRule extends AbstractAppPlugin
        implements CommonActiveScanRuleInfo {

    private static final Logger LOGGER = LogManager.getLogger(UsernameEnumerationScanRule.class);

    private static final Map<String, String> ALERT_TAGS;

    static {
        Map<String, String> alertTags =
                new HashMap<>(
                        CommonAlertTag.toMap(
                                CommonAlertTag.OWASP_2025_A02_SEC_MISCONFIG,
                                CommonAlertTag.OWASP_2021_A05_SEC_MISCONFIG,
                                CommonAlertTag.OWASP_2017_A06_SEC_MISCONFIG,
                                CommonAlertTag.WSTG_V42_IDNT_04_ACCOUNT_ENUMERATION));
        alertTags.put(PolicyTag.PENTEST.getTag(), "");
        ALERT_TAGS = Collections.unmodifiableMap(alertTags);
    }

    private ExtensionAuthentication extAuth;

    @Override
    public int getId() {
        return 40023;
    }

    @Override
    public String getName() {
        return Constant.messages.getString("ascanbeta.usernameenumeration.name");
    }

    @Override
    public String getDescription() {
        return Constant.messages.getString("ascanbeta.usernameenumeration.desc");
    }

    @Override
    public int getCategory() {
        return Category.INFO_GATHER;
    }

    @Override
    public String getSolution() {
        return Constant.messages.getString("ascanbeta.usernameenumeration.soln");
    }

    @Override
    public String getReference() {
        return Constant.messages.getString("ascanbeta.usernameenumeration.refs");
    }

    @Override
    public void init() {
        LOGGER.debug("Initialising");

        extAuth =
                Control.getSingleton()
                        .getExtensionLoader()
                        .getExtension(ExtensionAuthentication.class);

        if (!shouldContinue(extAuth.getModel().getSession().getContexts())) {
            LOGGER.info(
                    "There does not appear to be any configured contexts using Form-based Authentication. Further attempts during the current scan will be skipped.");
            this.getParent().pluginSkipped(this);
        }
    }

    /**
     * looks for username enumeration in the login page, by changing the username field to be a
     * valid / invalid user, and looking for differences in the response
     */
    @Override
    public void scan() {

        // the technique to determine if usernames can be enumerated is as follows, using a variant
        // of the Freiling+Schinzel method,
        // adapted to the case where we do not know which is the username field
        //
        // 1) Request the original URL n times. (The original URL is assumed to have a valid
        // username, if not a valid password). Store the results in A[].
        // 2) Measure how similar the responses in A[] are to each other (the noise in the output)
        // 3) for each parameter in the original URL (ie, for URL params, form params, and cookie
        // params)
        //	4) Change the current parameter (which we assume is the username parameter) to an invalid
        // username (randomly), and request the URL n times. Store the results in B[].
        //	5) Check that B[] is at least as stable as A[]
        //	6) If every response in B[] differs from A[] by more than A[] differs from itself, then
        // there is a Username Enumeration issue on the current parameter

        try {
            boolean loginUrl = false;

            // Are we dealing with a login url in any of the contexts of which this uri is part
            URI requestUri = getBaseMsg().getRequestHeader().getURI();

            List<Context> contextList =
                    extAuth.getModel().getSession().getContextsForUrl(requestUri.toString());

            // now loop, and see if the url is a login url in each of the contexts in turn...
            for (Context context : contextList) {
                URI loginUri = extAuth.getLoginRequestURIForContext(context);
                if (loginUri != null
                        && requestUri.getScheme().equals(loginUri.getScheme())
                        && requestUri.getHost().equals(loginUri.getHost())
                        && requestUri.getPort() == loginUri.getPort()
                        && Objects.equals(requestUri.getPath(), loginUri.getPath())) {
                    // we got this far.. only the method (GET/POST), user details, query params,
                    // fragment, and POST params are possibly different from the login page.
                    loginUrl = true;
                    LOGGER.info(
                            "{} falls within a context, and is the defined Login URL. Scanning for possible Username Enumeration vulnerability.",
                            requestUri);
                    break;
                }
            }

            if (!loginUrl) {
                LOGGER.debug("{} is not a defined Login URL.", requestUri);
                return; // No need to continue for this URL
            }

            // find all params set in the request (GET/POST/Cookie)
            TreeSet<HtmlParameter> htmlParams = new TreeSet<>();
            htmlParams.addAll(getBaseMsg().getRequestHeader().getCookieParams());
            htmlParams.addAll(getBaseMsg().getFormParams());
            htmlParams.addAll(getBaseMsg().getUrlParams());

            int numberOfRequests = 0;
            if (this.getAttackStrength() == AttackStrength.INSANE) {
                numberOfRequests = 50;
            } else if (this.getAttackStrength() == AttackStrength.HIGH) {
                numberOfRequests = 15;
            } else if (this.getAttackStrength() == AttackStrength.MEDIUM) {
                numberOfRequests = 5;
            } else if (this.getAttackStrength() == AttackStrength.LOW) {
                numberOfRequests = 3;
            }

            // 1) Request the original URL n times. (The original URL is assumed to have a valid
            // username, if not a valid password). Store the results in A[].
            // make sure to manually handle all redirects, and cookies that may be set in response.
            // allocate enough space for the responses

            StringBuilder responseA = null;
            StringBuilder responseB = null;
            List<ComparableResponse> responsesA = new ArrayList<>(numberOfRequests);
            List<String> redirectsA = new ArrayList<>(numberOfRequests);

            for (int i = 0; i < numberOfRequests; i++) {

                responseA = new StringBuilder(250);

                HttpMessage msgCpy = getNewMsg(); // clone the request, but not the response

                sendAndReceive(
                        msgCpy, false,
                        false); // request the URL, but do not automatically follow redirects.

                // get all cookies set in the response
                TreeSet<HtmlParameter> cookies = msgCpy.getResponseHeader().getCookieParams();

                int redirectCount = 0;
                while (HttpStatusCode.isRedirection(msgCpy.getResponseHeader().getStatusCode())) {
                    redirectCount++;

                    LOGGER.debug(
                            "Following redirect {} for message {} of {} iterations of the original query",
                            redirectCount,
                            i,
                            numberOfRequests);

                    // keep where each redirect goes, as the redirection logic may differ too (other
                    // headers, such as cookies and dates, change on every request)
                    responseA
                            .append(msgCpy.getResponseHeader().getHeader(HttpFieldsNames.LOCATION))
                            .append('\n');

                    // and manually follow the redirect
                    // create a new message from scratch
                    HttpMessage msgRedirect = new HttpMessage();

                    // create a new URI from the absolute location returned, and interpret it as
                    // escaped
                    // note that the standard says that the Location returned should be absolute,
                    // but it ain't always so...
                    URI newLocation =
                            new URI(
                                    msgCpy.getResponseHeader().getHeader(HttpFieldsNames.LOCATION),
                                    true);
                    try {
                        msgRedirect.getRequestHeader().setURI(newLocation);
                    } catch (Exception e) {
                        // the Location field contents may not be standards compliant. Lets generate
                        // a uri to use as a workaround where a relative path was
                        // given instead of an absolute one
                        URI newLocationWorkaround =
                                new URI(
                                        msgCpy.getRequestHeader().getURI(),
                                        msgCpy.getResponseHeader()
                                                .getHeader(HttpFieldsNames.LOCATION),
                                        true);
                        // try again, except this time, if it fails, don't try to handle it
                        LOGGER.debug(
                                "The Location [{}] specified in a redirect was not valid (not absolute?). Trying absolute workaround url [{}]",
                                newLocation,
                                newLocationWorkaround);
                        msgRedirect.getRequestHeader().setURI(newLocationWorkaround);
                    }
                    msgRedirect
                            .getRequestHeader()
                            .setMethod(HttpRequestHeader.GET); // it's always a GET for a redirect
                    msgRedirect
                            .getRequestHeader()
                            .setVersion(getBaseMsg().getRequestHeader().getVersion());
                    msgRedirect
                            .getRequestHeader()
                            .setContentLength(0); // since we send a GET, the body will be 0 long
                    if (!cookies.isEmpty()) {
                        // if a previous request sent back a cookie that has not since been
                        // invalidated, we need to set that cookie when following redirects, as a
                        // browser would
                        msgRedirect.getRequestHeader().setCookieParams(cookies);
                    }

                    LOGGER.debug("DEBUG: Following redirect to [{}]", newLocation);
                    sendAndReceive(msgRedirect, false, false); // do NOT redirect.. handle it here

                    // handle scenario where a cookie is unset in a subsequent iteration, or where
                    // the same cookie name is later re-assigned a different value
                    // ie, in these cases, do not simply (and dumbly) accumulate cookie detritus.
                    // first get all cookies set in the response
                    TreeSet<HtmlParameter> cookiesTemp =
                            msgRedirect.getResponseHeader().getCookieParams();
                    for (Iterator<HtmlParameter> redirectSetsCookieIterator =
                                    cookiesTemp.iterator();
                            redirectSetsCookieIterator.hasNext(); ) {
                        HtmlParameter cookieJustSet = redirectSetsCookieIterator.next();
                        // loop through each of the cookies we know about in cookies, to see if it
                        // matches by name.
                        // if so, delete that cookie, and add the one that was just set to cookies.
                        // if not, add the one that was just set to cookies.
                        for (Iterator<HtmlParameter> knownCookiesIterator = cookies.iterator();
                                knownCookiesIterator.hasNext(); ) {
                            HtmlParameter knownCookie = knownCookiesIterator.next();
                            if (cookieJustSet.getName().equals(knownCookie.getName())) {
                                knownCookiesIterator.remove();
                                break; // out of the loop for known cookies, back to the next cookie
                                // set in the response
                            }
                        } // end of loop for cookies we already know about
                        // we can now safely add the cookie that was just set into cookies, knowing
                        // it does not clash with anything else in there.
                        cookies.add(cookieJustSet);
                    } // end of for loop for cookies just set in the redirect

                    msgCpy = msgRedirect; // store the last redirect message into the MsgCpy, as we
                    // will be using it's output in a moment..
                } // end of loop to follow redirects

                // now that the redirections have all been handled.. was the request finally a
                // success or not?  Successful or Failed Logins would normally both return an OK
                // HTTP status
                if (!HttpStatusCode.isSuccess(msgCpy.getResponseHeader().getStatusCode())) {
                    LOGGER.debug(
                            "The original URL [{}] returned a non-OK HTTP status {} (after {} of {} steps). Could be indicative of SQL Injection, or some other error. The URL is not stable enough to look at Username Enumeration",
                            getBaseMsg().getRequestHeader().getURI(),
                            msgCpy.getResponseHeader().getStatusCode(),
                            i,
                            numberOfRequests);
                    return; // we have not even got as far as looking at the parameters, so just
                    // abort straight out of the method
                }

                LOGGER.debug("Done following redirects!");

                responsesA.add(comparableResponse(msgCpy));
                redirectsA.add(responseA.toString());
            }

            // 2) Measure how similar the responses in A[] are to each other (the noise in the
            // output)
            float similarityA = minSimilarity(responsesA.get(0), responsesA);
            LOGGER.debug(
                    "The original responses are at least {} similar to each other", similarityA);

            // 3) for each parameter in the original URL (ie, for URL params, form params, and
            // cookie params)
            for (Iterator<HtmlParameter> iter = htmlParams.iterator(); iter.hasNext(); ) {

                HttpMessage msgModifiedParam = getNewMsg();
                HtmlParameter currentHtmlParameter = iter.next();

                LOGGER.debug(
                        "Handling [{}] parameter [{}], with value [{}]",
                        currentHtmlParameter.getType(),
                        currentHtmlParameter.getName(),
                        currentHtmlParameter.getValue());

                // 4) Change the current parameter value (which we assume is the username parameter)
                // to an invalid username (randomly), and request the URL n times. Store the results
                // in B[].

                // get a random user name the same length as the original!
                String invalidUsername =
                        RandomStringUtils.secure()
                                .nextAlphabetic(currentHtmlParameter.getValue().length())
                                .toLowerCase(Locale.ROOT);

                LOGGER.debug("The invalid username chosen was [{}]", invalidUsername);

                TreeSet<HtmlParameter> requestParams = null;
                if (currentHtmlParameter.getType().equals(HtmlParameter.Type.cookie)) {
                    requestParams = msgModifiedParam.getRequestHeader().getCookieParams();
                    requestParams.remove(currentHtmlParameter);
                    requestParams.add(
                            new HtmlParameter(
                                    currentHtmlParameter.getType(),
                                    currentHtmlParameter.getName(),
                                    invalidUsername));
                    msgModifiedParam.setCookieParams(requestParams);
                } else if (currentHtmlParameter.getType().equals(HtmlParameter.Type.url)) {
                    requestParams = msgModifiedParam.getUrlParams();
                    requestParams.remove(currentHtmlParameter);
                    requestParams.add(
                            new HtmlParameter(
                                    currentHtmlParameter.getType(),
                                    currentHtmlParameter.getName(),
                                    invalidUsername));
                    msgModifiedParam.setGetParams(requestParams);
                } else if (currentHtmlParameter.getType().equals(HtmlParameter.Type.form)) {
                    requestParams = msgModifiedParam.getFormParams();
                    requestParams.remove(currentHtmlParameter);
                    requestParams.add(
                            new HtmlParameter(
                                    currentHtmlParameter.getType(),
                                    currentHtmlParameter.getName(),
                                    invalidUsername));
                    msgModifiedParam.setFormParams(requestParams);
                }

                LOGGER.debug(
                        "About to loop for {} iterations with an incorrect user of the same length",
                        numberOfRequests);

                boolean continueForParameter = true;
                List<ComparableResponse> responsesB = new ArrayList<>(numberOfRequests);
                List<String> redirectsB = new ArrayList<>(numberOfRequests);
                for (int i = 0; i < numberOfRequests && continueForParameter; i++) {

                    responseB = new StringBuilder(250);

                    HttpMessage msgCpy = msgModifiedParam;

                    sendAndReceive(msgCpy, false, false);

                    TreeSet<HtmlParameter> cookies = msgCpy.getResponseHeader().getCookieParams();

                    int redirectCount = 0;
                    while (HttpStatusCode.isRedirection(
                            msgCpy.getResponseHeader().getStatusCode())) {
                        redirectCount++;

                        LOGGER.debug(
                                "Following redirect {} for message {} of {} iterations of the modified query.",
                                redirectCount,
                                i,
                                numberOfRequests);

                        // keep where each redirect goes, as the redirection logic may differ too
                        // (other
                        // headers, such as cookies and dates, change on every request)
                        responseB
                                .append(
                                        msgCpy.getResponseHeader()
                                                .getHeader(HttpFieldsNames.LOCATION))
                                .append('\n');

                        // and manually follow the redirect
                        // create a new message from scratch
                        HttpMessage msgRedirect = new HttpMessage();

                        // create a new URI from the absolute location returned, and interpret it as
                        // escaped
                        // note that the standard says that the Location returned should be
                        // absolute, but it ain't always so...
                        URI newLocation =
                                new URI(
                                        msgCpy.getResponseHeader()
                                                .getHeader(HttpFieldsNames.LOCATION),
                                        true);
                        try {
                            msgRedirect.getRequestHeader().setURI(newLocation);
                        } catch (Exception e) {
                            // the Location field contents may not be standards compliant. Lets
                            // generate a uri to use as a workaround where a relative path was
                            // given instead of an absolute one
                            URI newLocationWorkaround =
                                    new URI(
                                            msgCpy.getRequestHeader().getURI(),
                                            msgCpy.getResponseHeader()
                                                    .getHeader(HttpFieldsNames.LOCATION),
                                            true);
                            // try again, except this time, if it fails, don't try to handle it
                            LOGGER.debug(
                                    "The Location [{}] specified in a redirect was not valid (not absolute?). Trying absolute workaround url [{}]",
                                    newLocation,
                                    newLocationWorkaround);
                            msgRedirect.getRequestHeader().setURI(newLocationWorkaround);
                        }
                        msgRedirect.getRequestHeader().setMethod(HttpRequestHeader.GET);
                        msgRedirect
                                .getRequestHeader()
                                .setVersion(getBaseMsg().getRequestHeader().getVersion());
                        msgRedirect
                                .getRequestHeader()
                                .setContentLength(
                                        0); // since we send a GET, the body will be 0 long
                        if (!cookies.isEmpty()) {
                            // if a previous request sent back a cookie that has not since been
                            // invalidated, we need to set that cookie when following redirects, as
                            // a browser would
                            msgRedirect.getRequestHeader().setCookieParams(cookies);
                        }

                        sendAndReceive(
                                msgRedirect, false, false); // do NOT redirect.. handle it here

                        // handle scenario where a cookie is unset in a subsequent iteration, or
                        // where the same cookie name is later re-assigned a different value
                        // ie, in these cases, do not simply (and dumbly) accumulate cookie
                        // detritus.
                        // first get all cookies set in the response
                        TreeSet<HtmlParameter> cookiesTemp =
                                msgRedirect.getResponseHeader().getCookieParams();
                        for (Iterator<HtmlParameter> redirectSetsCookieIterator =
                                        cookiesTemp.iterator();
                                redirectSetsCookieIterator.hasNext(); ) {
                            HtmlParameter cookieJustSet = redirectSetsCookieIterator.next();
                            // loop through each of the cookies we know about in cookies, to see if
                            // it matches by name.
                            // if so, delete that cookie, and add the one that was just set to
                            // cookies.
                            // if not, add the one that was just set to cookies.
                            for (Iterator<HtmlParameter> knownCookiesIterator = cookies.iterator();
                                    knownCookiesIterator.hasNext(); ) {
                                HtmlParameter knownCookie = knownCookiesIterator.next();
                                if (cookieJustSet.getName().equals(knownCookie.getName())) {
                                    knownCookiesIterator.remove();
                                    break; // out of the loop for known cookies, back to the next
                                    // cookie set in the response
                                }
                            } // end of loop for cookies we already know about
                            // we can now safely add the cookie that was just set into cookies,
                            // knowing it does not clash with anything else in there.
                            cookies.add(cookieJustSet);
                        } // end of for loop for cookies just set in the redirect

                        msgCpy = msgRedirect; // store the last redirect message into the MsgCpy, as
                        // we will be using it's output in a moment..
                    } // end of loop to follow redirects

                    // now that the redirections have all been handled.. was the request finally a
                    // success or not?  Successful or Failed Logins would normally both return an OK
                    // HTTP status
                    if (!HttpStatusCode.isSuccess(msgCpy.getResponseHeader().getStatusCode())) {
                        LOGGER.debug(
                                "The modified URL [{}] returned a non-OK HTTP status {} (after {} of {} steps for [{}] parameter {}). Could be indicative of SQL Injection, or some other error. The URL is not stable enough to look at Username Enumeration",
                                msgModifiedParam.getRequestHeader().getURI(),
                                msgCpy.getResponseHeader().getStatusCode(),
                                i + 1,
                                numberOfRequests,
                                currentHtmlParameter.getType(),
                                currentHtmlParameter.getName());
                        continueForParameter = false;
                        continue; // skip directly to the next parameter
                    }

                    LOGGER.debug("Done following redirects!");

                    responsesB.add(comparableResponse(msgCpy));
                    redirectsB.add(responseB.toString());
                }

                // if we didn't hit something with one of the iterations for the parameter (ie, if
                // the output when changing the param is stable),
                // check if the parameter might be vulnerable by comparing its responses with the
                // original responses for a valid login
                if (!responsesB.isEmpty() && continueForParameter) {
                    // 5) Check that B[] is at least as stable as A[], so the difference is not
                    // noise
                    // (a CAPTCHA or WAF kicking in, for example)
                    float stabilityB = minSimilarity(responsesB.get(0), responsesB);
                    // 6) Raise if every response in B[] differs from A[] by more than A[] differs
                    // from itself
                    float similarityAB = maxSimilarity(responsesA.get(0), responsesB);
                    LOGGER.debug(
                            "[{}] parameter [{}]: original responses at least {} similar, invalid ones at least {} similar to each other and at most {} similar to the original",
                            currentHtmlParameter.getType(),
                            currentHtmlParameter.getName(),
                            similarityA,
                            stabilityB,
                            similarityAB);
                    // the redirect targets are compared exactly: they can differ by a single
                    // character, which the response comparison does not weigh
                    boolean redirectsDiffer =
                            allSame(redirectsA)
                                    && allSame(redirectsB)
                                    && !redirectsA.get(0).equals(redirectsB.get(0));
                    if (stabilityB >= similarityA && similarityAB < similarityA) {
                        buildAlert(
                                        currentHtmlParameter,
                                        Constant.messages.getString(
                                                "ascanbeta.usernameenumeration.alert.extrainfo",
                                                currentHtmlParameter.getType(),
                                                currentHtmlParameter.getName(),
                                                currentHtmlParameter.getValue(),
                                                invalidUsername,
                                                percent(similarityAB),
                                                percent(similarityA)))
                                .setMessage(getBaseMsg())
                                .raise();
                    } else if (redirectsDiffer) {
                        buildAlert(
                                        currentHtmlParameter,
                                        Constant.messages.getString(
                                                "ascanbeta.usernameenumeration.alert.extrainfo.redirect",
                                                currentHtmlParameter.getType(),
                                                currentHtmlParameter.getName(),
                                                currentHtmlParameter.getValue(),
                                                invalidUsername,
                                                redirectsA.get(0).trim(),
                                                redirectsB.get(0).trim()))
                                .setMessage(getBaseMsg())
                                .raise();

                    } else {
                        LOGGER.debug(
                                "[{}] parameter [{}] looks ok (Invalid Usernames cannot be distinguished from Valid usernames)",
                                currentHtmlParameter.getType(),
                                currentHtmlParameter.getName());
                    }
                }
            } // end of the for loop around the parameter list

        } catch (IOException e) {
            // Do not try to internationalise this.. we need an error message in any event..
            // if it's in English, it's still better than not having it at all.
            LOGGER.debug("An error occurred checking a url for Username Enumeration issues", e);
        }
    }

    @Override
    public int getRisk() {
        return Alert.RISK_INFO;
    }

    /**
     * gets the Longest Common Subsequence of two strings, using Dynamic programming techniques, and
     * minimal memory
     *
     * @param a the first String
     * @param b the second String
     * @return the Longest Common Subsequence of a and b
     */
    private static ComparableResponse comparableResponse(HttpMessage msg) {
        // headers left out: cookies and dates differ on every request
        return new ComparableResponse(
                msg.getResponseHeader().getStatusCode(),
                msg.getResponseBody().toString(),
                Map.of(),
                "");
    }

    private static boolean allSame(List<String> values) {
        return values.stream().distinct().count() == 1;
    }

    private static float minSimilarity(
            ComparableResponse reference, List<ComparableResponse> responses) {
        float min = 1f;
        for (ComparableResponse response : responses) {
            min = Math.min(min, reference.compareWith(response));
        }
        return min;
    }

    private static float maxSimilarity(
            ComparableResponse reference, List<ComparableResponse> responses) {
        float max = 0f;
        for (ComparableResponse response : responses) {
            max = Math.max(max, reference.compareWith(response));
        }
        return max;
    }

    private static boolean shouldContinue(List<Context> contextList) {
        boolean hasAuth = false;
        for (Context context : contextList) {
            if (context.getAuthenticationMethod() instanceof FormBasedAuthenticationMethod) {
                hasAuth = true;
                break;
            }
        }
        return hasAuth;
    }

    @Override
    public int getCweId() {
        return 204; // CWE-204: Observable Response Discrepancy
    }

    @Override
    public int getWascId() {
        return 13; // Info leakage
    }

    @Override
    public Map<String, String> getAlertTags() {
        return ALERT_TAGS;
    }

    private AlertBuilder buildAlert(HtmlParameter param, String otherInfo) {
        return newAlert()
                .setConfidence(Alert.CONFIDENCE_LOW)
                .setParam(param.getName())
                .setAttack(
                        Constant.messages.getString(
                                "ascanbeta.usernameenumeration.alert.attack",
                                param.getType(),
                                param.getName()))
                .setOtherInfo(otherInfo);
    }

    private static String percent(float value) {
        return String.format(Locale.ROOT, "%.1f%%", value * 100);
    }

    @Override
    public List<Alert> getExampleAlerts() {
        return List.of(
                buildAlert(
                                new HtmlParameter(HtmlParameter.Type.form, "username", "admin"),
                                Constant.messages.getString(
                                        "ascanbeta.usernameenumeration.alert.extrainfo",
                                        HtmlParameter.Type.form,
                                        "username",
                                        "admin",
                                        "invaliduser123",
                                        percent(0.75f),
                                        percent(1f)))
                        .build());
    }
}
