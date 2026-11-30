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
package org.zaproxy.zap.extension.zest;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasKey;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.lang.reflect.Modifier;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.jar.JarFile;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import javax.xml.parsers.DocumentBuilderFactory;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;
import org.zaproxy.zest.core.v1.ZestActionSleep;
import org.zaproxy.zest.core.v1.ZestAssertion;
import org.zaproxy.zest.core.v1.ZestElement;
import org.zaproxy.zest.core.v1.ZestExpression;
import org.zaproxy.zest.core.v1.ZestJSON;
import org.zaproxy.zest.core.v1.ZestStatement;

/** Unit test for {@link ZestHelp}. */
class ZestHelpUnitTest {

    private static final Path HELP_DIR =
            Path.of("src/main/javahelp/org/zaproxy/zap/extension/zest/resources/help");

    private static final Pattern HREF_PATTERN =
            Pattern.compile("href=\"(?![a-z]+:)([^\"#]*)(?:#([^\"]*))?\"");

    private static final Pattern PRE_PATTERN = Pattern.compile("(?s)<pre>(.*?)</pre>");

    private static Map<String, String> helpMap;

    @BeforeAll
    static void readHelpMap() throws Exception {
        helpMap = readMap(HELP_DIR.resolve("map.jhm"));
    }

    @Test
    void shouldReturnHelpIdFromClassName() {
        assertThat(
                ZestHelp.getHelpId(ZestActionSleep.class),
                is(equalTo("addon.zest.ZestActionSleep")));
    }

    @Test
    void shouldReturnHelpIdFromElement() {
        assertThat(
                ZestHelp.getHelpId(new ZestActionSleep()),
                is(equalTo("addon.zest.ZestActionSleep")));
    }

    @Test
    void shouldReturnStatementsHelpIdForNull() {
        assertThat(ZestHelp.getHelpId((ZestElement) null), is(equalTo("addon.zest.statements")));
        assertThat(
                ZestHelp.getHelpId((Class<? extends ZestElement>) null),
                is(equalTo("addon.zest.statements")));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                ZestHelp.HELP_ID_STATEMENTS,
                ZestHelp.HELP_ID_EDITING,
                ZestHelp.HELP_ID_OPTIONS,
                ZestHelp.HELP_ID_RECORDING,
                ZestHelp.HELP_ID_RUNNING,
                ZestHelp.HELP_ID_SCRIPT_TYPES,
                ZestHelp.HELP_ID_VARIABLES
            })
    void shouldHaveHelpForConstants(String helpId) {
        assertThat(helpMap, hasKey(helpId));
    }

    @ParameterizedTest
    @MethodSource("zestElementClasses")
    void shouldHaveHelpForZestElement(Class<? extends ZestElement> elementClass) {
        assertThat(helpMap, hasKey(ZestHelp.getHelpId(elementClass)));
    }

    @Test
    void shouldHaveHelpFilesForAllMapEntries() {
        List<String> missing =
                helpMap.values().stream()
                        .filter(
                                url ->
                                        !Files.isRegularFile(
                                                HELP_DIR.resolve(url.replaceFirst("#.*", ""))))
                        .toList();
        assertThat(missing, is(empty()));
    }

    @Test
    void shouldHaveValidRelativeLinks() throws IOException {
        List<String> broken;
        try (Stream<Path> files = Files.walk(HELP_DIR.resolve("contents"))) {
            broken =
                    files.filter(f -> f.toString().endsWith(".html"))
                            .flatMap(ZestHelpUnitTest::brokenLinks)
                            .toList();
        }
        assertThat(broken, is(empty()));
    }

    @ParameterizedTest
    @MethodSource("statementExamples")
    void shouldHaveValidJsonExamples(String example, @TempDir Path tempDir) throws Exception {
        // Given
        // Loop files are read when the script is loaded, so use one that exists
        Path file = Files.writeString(tempDir.resolve("file.txt"), "a");
        example =
                example.replaceAll(
                        "(\"pathToFile\": \")[^\"]*\"",
                        "$1" + Matcher.quoteReplacement(file.toString()) + "\"");
        ObjectMapper mapper = new ObjectMapper();
        JsonNode expected = mapper.readTree(example);
        // When
        ZestElement element = ZestJSON.fromString(example);
        JsonNode actual = mapper.readTree(ZestJSON.toString(element));
        // Then
        List<String> differences = new ArrayList<>();
        compare("", expected, actual, differences);
        assertThat(differences, is(empty()));
    }

    static Stream<String> statementExamples() throws IOException {
        List<String> examples = new ArrayList<>();
        try (Stream<Path> files = Files.walk(HELP_DIR.resolve("contents/statements"))) {
            for (Path file : files.filter(f -> f.toString().endsWith(".html")).toList()) {
                Matcher m = PRE_PATTERN.matcher(Files.readString(file));
                while (m.find()) {
                    examples.add(
                            m.group(1)
                                    .replace("&lt;", "<")
                                    .replace("&gt;", ">")
                                    .replace("&quot;", "\"")
                                    .replace("&amp;", "&"));
                }
            }
        }
        assertThat(examples, is(not(empty())));
        return examples.stream();
    }

    /** Checks that every property in the expected JSON has the same value in the actual JSON. */
    private static void compare(
            String path, JsonNode expected, JsonNode actual, List<String> differences) {
        if (expected.isObject()) {
            for (Map.Entry<String, JsonNode> field : expected.properties()) {
                String fieldPath = path + "/" + field.getKey();
                JsonNode actualValue = actual == null ? null : actual.get(field.getKey());
                if (actualValue == null) {
                    differences.add(fieldPath + " missing");
                } else {
                    compare(fieldPath, field.getValue(), actualValue, differences);
                }
            }
        } else if (expected.isArray()) {
            if (actual == null || !actual.isArray() || actual.size() != expected.size()) {
                differences.add(path + " array differs");
                return;
            }
            for (int i = 0; i < expected.size(); i++) {
                compare(path + "/" + i, expected.get(i), actual.get(i), differences);
            }
        } else if (!expected.equals(actual)) {
            differences.add(path + " expected " + expected + " but was " + actual);
        }
    }

    static Stream<Class<? extends ZestElement>> zestElementClasses() throws Exception {
        Path jar =
                Path.of(
                        ZestStatement.class
                                .getProtectionDomain()
                                .getCodeSource()
                                .getLocation()
                                .toURI());
        try (JarFile jarFile = new JarFile(jar.toFile())) {
            List<String> names =
                    Collections.list(jarFile.entries()).stream()
                            .map(e -> e.getName())
                            .filter(n -> n.startsWith("org/zaproxy/zest/core/v1/"))
                            .filter(n -> n.endsWith(".class") && !n.contains("$"))
                            .map(n -> n.substring(0, n.length() - 6).replace('/', '.'))
                            .toList();
            List<Class<? extends ZestElement>> classes =
                    names.stream()
                            .map(ZestHelpUnitTest::loadClass)
                            .filter(ZestHelpUnitTest::isEditableElement)
                            .<Class<? extends ZestElement>>map(c -> c.asSubclass(ZestElement.class))
                            .toList();
            assertThat(classes, is(not(empty())));
            return classes.stream();
        }
    }

    private static Class<?> loadClass(String name) {
        try {
            return Class.forName(name);
        } catch (ClassNotFoundException e) {
            throw new RuntimeException(e);
        }
    }

    private static boolean isEditableElement(Class<?> c) {
        return !c.isInterface()
                && !Modifier.isAbstract(c.getModifiers())
                && (ZestStatement.class.isAssignableFrom(c)
                        || ZestExpression.class.isAssignableFrom(c)
                        || ZestAssertion.class.isAssignableFrom(c));
    }

    private static Stream<String> brokenLinks(Path file) {
        try {
            Matcher m = HREF_PATTERN.matcher(Files.readString(file));
            return m.results()
                    .filter(r -> isBrokenLink(file, r.group(1), r.group(2)))
                    .map(r -> HELP_DIR.relativize(file) + " -> " + r.group());
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    /**
     * Tells whether or not the link is broken, the target file must exist and contain the anchor,
     * if any. Anchors must use {@code <a name>}, the help viewer does not support {@code id}.
     */
    private static boolean isBrokenLink(Path file, String path, String anchor) {
        Path target = path.isEmpty() ? file : file.resolveSibling(path);
        if (!Files.isRegularFile(target)) {
            return true;
        }
        try {
            return anchor != null
                    && !Files.readString(target).contains("<a name=\"" + anchor + "\"");
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    private static Map<String, String> readMap(Path file) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        NodeList nodes =
                factory.newDocumentBuilder().parse(file.toFile()).getElementsByTagName("mapID");
        return IntStream.range(0, nodes.getLength())
                .mapToObj(i -> (Element) nodes.item(i))
                .collect(
                        Collectors.toMap(
                                e -> e.getAttribute("target"), e -> e.getAttribute("url")));
    }
}
