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
package org.zaproxy.addon.params.internal.db;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.UUID;
import javax.jdo.Constants;
import javax.jdo.JDOHelper;
import javax.jdo.PersistenceManagerFactory;
import org.datanucleus.PropertyNames;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/** Unit tests for {@link ParamsDao}, using an in-memory HSQLDB and the real migrations. */
class ParamsDaoUnitTest {

    private static final String USER = "SA";
    private static final String PASSWORD = "";

    private final String url = "jdbc:hsqldb:mem:" + UUID.randomUUID();
    private PersistenceManagerFactory pmf;

    @AfterEach
    void cleanUp() throws Exception {
        if (pmf != null) {
            pmf.close();
        }
        try (Connection c = DriverManager.getConnection(url, USER, PASSWORD);
                Statement s = c.createStatement()) {
            s.execute("SHUTDOWN");
        }
    }

    private Flyway flyway() {
        return Flyway.configure(getClass().getClassLoader())
                .table("PARAMS_FLYWAY_SCHEMA_HISTORY")
                .baselineOnMigrate(true)
                .baselineVersion("0")
                .dataSource(url, USER, PASSWORD)
                .load();
    }

    private void openPmf() {
        Properties props = new Properties();
        props.setProperty(Constants.PROPERTY_CONNECTION_URL, url);
        props.setProperty(Constants.PROPERTY_CONNECTION_USER_NAME, USER);
        props.setProperty(Constants.PROPERTY_CONNECTION_PASSWORD, PASSWORD);
        props.put(PropertyNames.PROPERTY_CLASSLOADER_PRIMARY, getClass().getClassLoader());
        pmf = JDOHelper.getPersistenceManagerFactory(props, "params", getClass().getClassLoader());
    }

    private long newParam() {
        return ParamsDao.insert(pmf, "site", "url", "name", 1, "").paramId();
    }

    private void migrateAndOpen() {
        flyway().migrate();
        openPmf();
    }

    @Test
    void shouldInsertAndRetrieveValuesInOrder() {
        // Given
        migrateAndOpen();
        long id = newParam();
        // When
        int inserted = ParamsDao.insertValues(pmf, id, List.of("b", "a", "c"));
        // Then
        assertThat(inserted, is(3));
        assertThat(ParamsDao.getValues(pmf, id, 100), contains("b", "a", "c"));
        assertThat(ParamsDao.getAll(pmf).get(0).values(), contains("b", "a", "c"));
    }

    @Test
    void shouldIgnoreDuplicateValues() {
        // Given
        migrateAndOpen();
        long id = newParam();
        ParamsDao.insertValues(pmf, id, List.of("a", "b"));
        // When
        int inserted = ParamsDao.insertValues(pmf, id, List.of("b", "c", "c"));
        // Then
        assertThat(inserted, is(1));
        assertThat(ParamsDao.getValues(pmf, id, 100), contains("a", "b", "c"));
    }

    @Test
    void shouldAllowSameValueForDifferentParams() {
        // Given
        migrateAndOpen();
        long id1 = newParam();
        long id2 = newParam();
        // When
        ParamsDao.insertValues(pmf, id1, List.of("a"));
        ParamsDao.insertValues(pmf, id2, List.of("a"));
        // Then
        assertThat(ParamsDao.getValues(pmf, id1, 100), contains("a"));
        assertThat(ParamsDao.getValues(pmf, id2, 100), contains("a"));
    }

    @Test
    void shouldCapValues() {
        // Given
        migrateAndOpen();
        long id = newParam();
        List<String> values = new ArrayList<>();
        for (int i = 0; i < ParamsDao.MAX_VALUES + 20; i++) {
            values.add("v" + i);
        }
        // When
        int inserted = ParamsDao.insertValues(pmf, id, values);
        int insertedLater = ParamsDao.insertValues(pmf, id, List.of("more"));
        // Then
        assertThat(inserted, is(ParamsDao.MAX_VALUES));
        assertThat(insertedLater, is(0));
        assertThat(ParamsDao.getValues(pmf, id, 1000), hasSize(ParamsDao.MAX_VALUES));
    }

    @Test
    void shouldLimitRetrievedValues() {
        // Given
        migrateAndOpen();
        long id = newParam();
        ParamsDao.insertValues(pmf, id, List.of("a", "b", "c"));
        // When
        List<String> values = ParamsDao.getValues(pmf, id, 2);
        // Then
        assertThat(values, contains("a", "b"));
    }

    @Test
    void shouldNotRewriteValuesOnParentUpdate() {
        // Given
        migrateAndOpen();
        long id = newParam();
        ParamsDao.insertValues(pmf, id, List.of("a"));
        // When
        ParamsDao.update(pmf, id, 50, "session");
        // Then
        RecordParam rp = ParamsDao.getAll(pmf).get(0);
        assertThat(rp.used(), is(50));
        assertThat(rp.flags(), is("session"));
        assertThat(rp.values(), contains("a"));
    }

    @Test
    void shouldReturnNoValuesForNewParam() {
        // Given
        migrateAndOpen();
        long id = newParam();
        // When
        List<String> values = ParamsDao.getValues(pmf, id, 100);
        // Then
        assertThat(values, is(empty()));
    }

    @Test
    void shouldMigrateLegacyValsRespectingLimits() throws Exception {
        // Given
        // Legacy schema (with VALS) containing fat rows
        flyway().migrate();
        try (Connection c = DriverManager.getConnection(url, USER, PASSWORD);
                Statement s = c.createStatement()) {
            s.execute("DROP TABLE \"PARAMS_PARAM_VALUE\"");
            s.execute("DROP TABLE \"PARAMS_FLYWAY_SCHEMA_HISTORY\"");
            s.execute(
                    "ALTER TABLE \"PARAMS_PARAM\" ADD COLUMN \"VALS\" VARCHAR(8388608) DEFAULT '' NOT NULL");
            StringBuilder many = new StringBuilder();
            for (int i = 0; i < 150; i++) {
                many.append(i == 0 ? "" : ",").append("v").append(i);
            }
            s.execute(
                    "INSERT INTO \"PARAMS_PARAM\" (\"SITE\",\"TYPE\",\"NAME\",\"USED\",\"FLAGS\",\"VALS\") VALUES ('s','url','many',1,'','"
                            + many
                            + "')");
            s.execute(
                    "INSERT INTO \"PARAMS_PARAM\" (\"SITE\",\"TYPE\",\"NAME\",\"USED\",\"FLAGS\",\"VALS\") VALUES ('s','url','dup',1,'','a,b,a,x%2Cy')");
            s.execute(
                    "INSERT INTO \"PARAMS_PARAM\" (\"SITE\",\"TYPE\",\"NAME\",\"USED\",\"FLAGS\",\"VALS\") VALUES ('s','url','long',1,'','"
                            + "z".repeat(9000)
                            + "')");
        }
        // When
        // Baseline at V1 so V2 runs
        Flyway.configure(getClass().getClassLoader())
                .table("PARAMS_FLYWAY_SCHEMA_HISTORY")
                .baselineOnMigrate(true)
                .baselineVersion("1")
                .dataSource(url, USER, PASSWORD)
                .load()
                .migrate();
        openPmf();
        // Then
        List<RecordParam> all = ParamsDao.getAll(pmf);
        assertThat(all, hasSize(3));
        assertThat(all.get(0).values(), hasSize(ParamsDao.MAX_VALUES));
        assertThat(all.get(0).values().get(0), is("v0"));
        assertThat(all.get(1).values(), contains("a", "b", "x,y"));
        assertThat(all.get(2).values().get(0).length(), is(ParamsDao.MAX_VALUE_LENGTH));
    }
}
