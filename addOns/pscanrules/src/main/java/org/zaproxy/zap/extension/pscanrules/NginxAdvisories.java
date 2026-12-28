/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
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
package org.zaproxy.zap.extension.pscanrules;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.io.StringReader;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import java.util.stream.StreamSupport;
import javax.xml.parsers.ParserConfigurationException;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.zaproxy.zap.extension.pscanrules.AdvisoryUtils.ParsedRange;
import org.zaproxy.zap.extension.pscanrules.KnownVulnerabilities.Severity;
import org.zaproxy.zap.extension.pscanrules.KnownVulnerabilities.Vulnerability;
import org.zaproxy.zap.utils.XmlUtils;

/**
 * Converts the security advisories in the nginx.org source file {@link #XML_URL} into {@link
 * Vulnerability vulnerabilities}. The file gives, for each issue, a title, the CVE (or the
 * identifier of another party), the vulnerable version ranges (first to last vulnerable release,
 * inclusive) and the releases which are not vulnerable ({@code 1.27.0+, 1.26.1+}, the first fixed
 * release of each line). It has no severity (the project stopped rating its issues), description or
 * publication date, so those come from the CVE record of each issue.
 *
 * <p>The vulnerable ranges span the lines which were patched, e.g. {@code 1.1.3-1.23.1} for an
 * issue fixed in the stable line from {@code 1.22.1}, so the patched releases of each stable line
 * are removed from them.
 */
final class NginxAdvisories {

    static final String SOURCE_GENERATED = "nginx-advisories";
    static final String XML_URL =
            "https://raw.githubusercontent.com/nginx/nginx.org/master/xml/en/security_advisories.xml";
    static final String ADVISORIES_URL = "https://nginx.org/en/security_advisories.html";
    static final String CVE_API_URL = "https://cveawg.mitre.org/api/cve/";

    /** The simple DOCTYPE of the file, which refers to a DTD and has no internal subset. */
    private static final Pattern DOCTYPE = Pattern.compile("<!DOCTYPE[^\\[>]*>");

    private static final Pattern VERSION = Pattern.compile("\\d{1,6}\\.\\d{1,6}\\.\\d{1,6}");
    private static final Pattern FIXED = Pattern.compile("^(\\d+\\.\\d+\\.\\d+)\\+$");
    private static final Pattern WINDOWS = Pattern.compile("^nginx/Windows\\s+");

    /** The {@code vulnerable} and {@code good} values of an issue which has no version ranges. */
    private static final String ALL = "all";

    private static final String NONE = "none";

    /** The CVSS severities in the data of the CVE records, {@code NONE} is not a severity. */
    private static final Set<Severity> CVSS_SEVERITIES =
            Set.of(Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL);

    /**
     * The severity of the new issues which have no usable CVSS metric, e.g. those with no CVE or
     * whose CVE record is not (yet) published or has no scores. A warning is reported for each.
     */
    private static final Severity SEVERITY_NO_CVSS = Severity.MEDIUM;

    /** The CVSS versions of the metrics of a CVE record, newest first. */
    private static final List<String> CVSS_VERSIONS = List.of("cvssV4_0", "cvssV3_1", "cvssV3_0");

    /**
     * An advisory as listed in the source file.
     *
     * @param id the CVE, or the identifier of the advisory when it has none
     * @param title the title
     * @param advisoryUrl the project's own advisory (or that of another party), {@code null} if
     *     none
     * @param vulnerable the vulnerable versions, e.g. {@code 1.25.0-1.25.5, 1.26.0}
     * @param notVulnerable the versions which are not vulnerable, e.g. {@code 1.27.0+, 1.26.1+}
     */
    record Advisory(
            String id, String title, String advisoryUrl, String vulnerable, String notVulnerable) {

        boolean hasCve() {
            return KnownVulnerabilities.isCve(id);
        }
    }

    private NginxAdvisories() {}

    /**
     * Parses the advisories file, with ZAP's XML parser which does not load external resources.
     *
     * @param xml the file
     * @return the advisories, in file order
     * @throws IllegalArgumentException if the file is not valid XML, has no advisories, or an
     *     advisory cannot be understood, so that changes to the file are noticed rather than
     *     silently dropped
     */
    static List<Advisory> parse(String xml) {
        Document document;
        try {
            // ZAP's parser rejects any DOCTYPE, the file's one (it refers to a DTD which is not
            // needed) is removed. Any other, e.g. one with entities, is still rejected.
            document =
                    XmlUtils.newXxeDisabledDocumentBuilderFactory()
                            .newDocumentBuilder()
                            .parse(
                                    new InputSource(
                                            new StringReader(
                                                    DOCTYPE.matcher(xml).replaceFirst(""))));
        } catch (ParserConfigurationException | SAXException | IOException e) {
            throw new IllegalArgumentException("Cannot parse the advisories: " + e.getMessage(), e);
        }
        List<Advisory> advisories = new ArrayList<>();
        NodeList sections = document.getElementsByTagName("security");
        for (int i = 0; i < sections.getLength(); i++) {
            // Only the advisories, not any other item in the file.
            NodeList items = sections.item(i).getChildNodes();
            for (int j = 0; j < items.getLength(); j++) {
                if (items.item(j) instanceof Element item && "item".equals(item.getTagName())) {
                    advisories.add(parseItem(item));
                }
            }
        }
        if (advisories.isEmpty()) {
            throw new IllegalArgumentException("The advisories file has no advisories");
        }
        return advisories;
    }

    private static Advisory parseItem(Element item) {
        String title = attribute(item, "name");
        String cve = attribute(item, "cve");
        String id = cve != null ? "CVE-" + cve : attribute(item, "core");
        String advisoryUrl = attribute(item, "advisory");
        if (advisoryUrl == null) {
            advisoryUrl = attribute(item, "href");
        }
        String vulnerable = attribute(item, "vulnerable");
        String notVulnerable = attribute(item, "good");
        if (id == null || title == null || vulnerable == null || notVulnerable == null) {
            throw new IllegalArgumentException("Cannot parse the advisory: " + title);
        }
        return new Advisory(id, title, advisoryUrl, vulnerable, notVulnerable);
    }

    /** The trimmed value of the attribute, {@code null} if it is missing or empty. */
    private static String attribute(Element element, String name) {
        String value = element.getAttribute(name).trim();
        return value.isEmpty() ? null : value;
    }

    /**
     * Converts an advisory, returning empty when it has no version ranges ({@code vulnerable="all"}
     * and {@code good="none"}), which is the case of issues which are not vulnerabilities, e.g.
     * unsanitised error log data.
     *
     * <p>The severity and the score are those of the newest CVSS metric of the CVE record. When
     * there is no usable metric (no CVE, no published record, or no scores) the score is left out,
     * a warning is reported, and the severity is the existing one of the issue, so that the ratings
     * of the older issues, which have no scores, are kept, else {@link #SEVERITY_NO_CVSS}, which is
     * marked as assumed, with the date, until there is a CVSS metric.
     *
     * @param advisory the advisory
     * @param cveRecord the CVE record of the advisory in CVE JSON 5 format, {@code null} if it has
     *     none or it is not published
     * @param existing the existing vulnerabilities, by ID, see {@link #byId(KnownVulnerabilities)}
     * @param today the date to mark an assumed severity with
     * @return the vulnerability, or empty
     * @throws IllegalArgumentException if the advisory cannot be understood
     */
    static Optional<Vulnerability> toVulnerability(
            Advisory advisory,
            JsonNode cveRecord,
            Map<String, Vulnerability> existing,
            LocalDate today) {
        String id = advisory.id();
        if (ALL.equals(advisory.vulnerable()) && NONE.equals(advisory.notVulnerable())) {
            System.out.printf("Skipping %s, it has no version ranges: %s%n", id, advisory.title());
            return Optional.empty();
        }

        List<ParsedRange> ranges = AdvisoryUtils.sorted(ranges(advisory), id);

        JsonNode containers = cveRecord == null ? null : cveRecord.path("containers");
        JsonNode cna = containers == null ? null : containers.path("cna");
        JsonNode metric = containers == null ? null : cvssMetric(containers).orElse(null);
        Severity severity;
        Double cvss = null;
        String assumed = null;
        if (metric != null) {
            severity = Severity.of(metric.path("baseSeverity").asText());
            cvss = metric.path("baseScore").asDouble();
        } else {
            Vulnerability previous = existing.get(id);
            Optional<Severity> previousSeverity =
                    previous == null ? Optional.empty() : Severity.find(previous.severity());
            String origin;
            if (previousSeverity.isEmpty()) {
                severity = SEVERITY_NO_CVSS;
                assumed = today.toString();
                origin = "assumed";
            } else {
                severity = previousSeverity.get();
                assumed = previous.severityAssumed();
                origin =
                        assumed == null
                                ? "kept from the existing data"
                                : "assumed on " + assumed + ", carried over";
            }
            System.out.printf(
                    "WARNING: No CVSS metric for %s, its severity is %s (%s) and it has no score.%n",
                    id, severity.getKey(), origin);
        }
        List<String> links = new ArrayList<>();
        if (advisory.advisoryUrl() != null) {
            links.add(advisory.advisoryUrl());
        }
        links.add(ADVISORIES_URL);
        if (advisory.hasCve()) {
            links.add("https://www.cve.org/CVERecord?id=" + id);
            links.add("https://nvd.nist.gov/vuln/detail/" + id);
        }
        return Optional.of(
                new Vulnerability(
                        id,
                        null,
                        advisory.title(),
                        cna == null ? "" : AdvisoryUtils.firstParagraph(description(cna)),
                        severity.getKey(),
                        cvss,
                        null,
                        ranges.stream().map(ParsedRange::toVersionRange).toList(),
                        links,
                        cna == null ? null : published(cveRecord, cna),
                        SOURCE_GENERATED,
                        assumed));
    }

    /**
     * The existing vulnerabilities by ID.
     *
     * @param existing the existing vulnerabilities
     * @return the vulnerabilities
     */
    static Map<String, Vulnerability> byId(KnownVulnerabilities existing) {
        Map<String, Vulnerability> byId = new HashMap<>();
        existing.vulnerabilities().forEach(v -> byId.put(v.cve(), v));
        return byId;
    }

    /**
     * The affected ranges: each stated range, first to last vulnerable release, ends before the
     * release after the last, and has the patched releases of the stable lines (the fixed versions
     * within it) removed. Windows only issues cannot be told from the {@code Server} header so
     * their ranges are assumed.
     */
    private static List<ParsedRange> ranges(Advisory advisory) {
        String id = advisory.id();
        boolean windows = WINDOWS.matcher(advisory.vulnerable()).find();
        List<String> fixed = new ArrayList<>();
        for (String part : advisory.notVulnerable().split(",\\s*")) {
            Matcher m = FIXED.matcher(part.trim());
            if (!m.matches()) {
                throw new IllegalArgumentException(id + ": unexpected fixed version " + part);
            }
            fixed.add(m.group(1));
        }

        List<ParsedRange> ranges = new ArrayList<>();
        for (String part : WINDOWS.matcher(advisory.vulnerable()).replaceFirst("").split(",\\s*")) {
            String[] bounds = part.trim().split("-", -1);
            if (bounds.length > 2 || !Stream.of(bounds).allMatch(NginxAdvisories::isVersion)) {
                throw new IllegalArgumentException(id + ": unexpected vulnerable versions " + part);
            }
            ranges.add(
                    new ParsedRange(
                            bounds[0],
                            AdvisoryUtils.bumpPatch(bounds[bounds.length - 1]),
                            windows,
                            true,
                            false));
        }

        for (String patched : fixed) {
            ranges = removePatchedLine(ranges, patched);
        }
        for (ParsedRange range : ranges) {
            if (fixed.stream()
                    .noneMatch(f -> KnownVulnerabilities.compareVersions(f, range.fixed()) >= 0)) {
                System.out.printf(
                        "WARNING: %s is fixed in %s but a vulnerable range ends after that.%n",
                        id, fixed);
            }
        }
        return ranges;
    }

    /**
     * Removes the releases of the line of the patched version, from it on, e.g. {@code 1.22.1} up
     * to {@code 1.23.0}, from the ranges which include it.
     */
    private static List<ParsedRange> removePatchedLine(List<ParsedRange> ranges, String patched) {
        String lineEnd = AdvisoryUtils.nextBranchStart(patched);
        List<ParsedRange> result = new ArrayList<>();
        for (ParsedRange range : ranges) {
            if (KnownVulnerabilities.compareVersions(patched, range.introduced()) > 0
                    && KnownVulnerabilities.compareVersions(patched, range.fixed()) < 0) {
                result.add(
                        new ParsedRange(range.introduced(), patched, range.assumed(), true, false));
                if (KnownVulnerabilities.compareVersions(lineEnd, range.fixed()) < 0) {
                    result.add(
                            new ParsedRange(lineEnd, range.fixed(), range.assumed(), true, false));
                }
            } else {
                result.add(range);
            }
        }
        return result;
    }

    private static boolean isVersion(String version) {
        return VERSION.matcher(version).matches();
    }

    private static String description(JsonNode cna) {
        return stream(cna.path("descriptions"))
                .filter(d -> d.path("lang").asText("").startsWith("en"))
                .map(d -> d.path("value").asText(""))
                .findFirst()
                .orElse("");
    }

    /**
     * The first CVSS metric with a score and a severity, from the CNA container of the record, else
     * from the first ADP container (e.g. CISA-ADP) which has one, the newest version first. Metrics
     * with other severities, e.g. {@code NONE}, are not used.
     */
    private static Optional<JsonNode> cvssMetric(JsonNode containers) {
        return Stream.concat(Stream.of(containers.path("cna")), stream(containers.path("adp")))
                .map(NginxAdvisories::cvssMetricOf)
                .flatMap(Optional::stream)
                .findFirst();
    }

    private static Optional<JsonNode> cvssMetricOf(JsonNode container) {
        return CVSS_VERSIONS.stream()
                .flatMap(version -> stream(container.path("metrics")).map(m -> m.path(version)))
                .filter(
                        m ->
                                m.path("baseScore").isNumber()
                                        && Severity.find(m.path("baseSeverity").asText())
                                                .filter(CVSS_SEVERITIES::contains)
                                                .isPresent())
                .findFirst();
    }

    /** The date part of the publication date of the record, else of the public date. */
    private static String published(JsonNode cveRecord, JsonNode cna) {
        return Stream.of(
                        cveRecord.path("cveMetadata").path("datePublished").asText(""),
                        cna.path("datePublic").asText(""))
                .filter(d -> d.length() >= 10)
                .map(d -> d.substring(0, 10))
                .findFirst()
                .orElse(null);
    }

    private static Stream<JsonNode> stream(JsonNode array) {
        return array.isArray() ? StreamSupport.stream(array.spliterator(), false) : Stream.empty();
    }
}
