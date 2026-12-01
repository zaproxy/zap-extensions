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

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.jdo.PersistenceManager;
import javax.jdo.PersistenceManagerFactory;
import javax.jdo.Query;
import javax.jdo.Transaction;

/** Persistence for tracked parameters in the Params add-on session table {@code PARAMS_PARAM}. */
public final class ParamsDao {

    /** The maximum number of distinct values stored per parameter. */
    public static final int MAX_VALUES = 100;

    /** The maximum length of a stored value, longer values are truncated. */
    public static final int MAX_VALUE_LENGTH = 8192;

    private ParamsDao() {}

    @SuppressWarnings("unchecked")
    public static List<RecordParam> getAll(PersistenceManagerFactory pmf) {
        PersistenceManager pm = pmf.getPersistenceManager();
        Query<ParamsRow> query = pm.newQuery(ParamsRow.class);
        query.setOrdering("paramId ascending");
        try {
            List<ParamsRow> rows = (List<ParamsRow>) query.execute();
            Map<Long, List<String>> values = getAllValues(pm);
            List<RecordParam> result = new ArrayList<>(rows.size());
            for (ParamsRow row : rows) {
                result.add(toRecord(row, values.getOrDefault(row.getParamId(), List.of())));
            }
            return result;
        } finally {
            query.closeAll();
            pm.close();
        }
    }

    public static RecordParam insert(
            PersistenceManagerFactory pmf,
            String site,
            String type,
            String name,
            int used,
            String flags) {
        ParamsRow row = new ParamsRow();
        row.setSite(site);
        row.setType(type);
        row.setName(name);
        row.setUsed(used);
        row.setFlags(flags);

        PersistenceManager pm = pmf.getPersistenceManager();
        Transaction tx = pm.currentTransaction();
        try {
            tx.begin();
            pm.makePersistent(row);
            pm.flush();
            tx.commit();
            return toRecord(row, List.of());
        } finally {
            if (tx.isActive()) {
                tx.rollback();
            }
            pm.close();
        }
    }

    public static void update(PersistenceManagerFactory pmf, long id, int used, String flags) {
        PersistenceManager pm = pmf.getPersistenceManager();
        Transaction tx = pm.currentTransaction();
        try {
            tx.begin();
            ParamsRow row = pm.getObjectById(ParamsRow.class, id);
            row.setUsed(used);
            row.setFlags(flags);
            tx.commit();
        } finally {
            if (tx.isActive()) {
                tx.rollback();
            }
            pm.close();
        }
    }

    /**
     * Inserts the given values for the given parameter, ignoring values already stored and any that
     * would exceed {@link #MAX_VALUES}. Callers are expected to pass values no longer than {@link
     * #MAX_VALUE_LENGTH}.
     *
     * @return the number of values actually inserted.
     */
    public static int insertValues(
            PersistenceManagerFactory pmf, long paramId, Collection<String> values) {
        if (values.isEmpty()) {
            return 0;
        }
        PersistenceManager pm = pmf.getPersistenceManager();
        Transaction tx = pm.currentTransaction();
        try {
            tx.begin();
            Set<String> existing = new HashSet<>(queryValues(pm, paramId, MAX_VALUES));
            int inserted = 0;
            for (String value : values) {
                if (existing.size() >= MAX_VALUES) {
                    break;
                }
                if (existing.add(value)) {
                    ParamsValueRow row = new ParamsValueRow();
                    row.setParamId(paramId);
                    row.setValue(value);
                    pm.makePersistent(row);
                    inserted++;
                }
            }
            tx.commit();
            return inserted;
        } finally {
            if (tx.isActive()) {
                tx.rollback();
            }
            pm.close();
        }
    }

    /** Gets at most {@code limit} values of the given parameter, in insertion order. */
    public static List<String> getValues(PersistenceManagerFactory pmf, long paramId, int limit) {
        PersistenceManager pm = pmf.getPersistenceManager();
        try {
            return queryValues(pm, paramId, limit);
        } finally {
            pm.close();
        }
    }

    @SuppressWarnings("unchecked")
    private static List<String> queryValues(PersistenceManager pm, long paramId, int limit) {
        Query<ParamsValueRow> query = pm.newQuery(ParamsValueRow.class);
        query.setFilter("paramId == pid");
        query.declareParameters("long pid");
        query.setOrdering("valueId ascending");
        query.setRange(0, limit);
        try {
            List<ParamsValueRow> rows = (List<ParamsValueRow>) query.execute(paramId);
            List<String> result = new ArrayList<>(rows.size());
            for (ParamsValueRow row : rows) {
                result.add(row.getValue());
            }
            return result;
        } finally {
            query.closeAll();
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<Long, List<String>> getAllValues(PersistenceManager pm) {
        Query<ParamsValueRow> query = pm.newQuery(ParamsValueRow.class);
        query.setOrdering("valueId ascending");
        try {
            Map<Long, List<String>> result = new HashMap<>();
            for (ParamsValueRow row : (List<ParamsValueRow>) query.execute()) {
                result.computeIfAbsent(row.getParamId(), k -> new ArrayList<>())
                        .add(row.getValue());
            }
            return result;
        } finally {
            query.closeAll();
        }
    }

    private static RecordParam toRecord(ParamsRow row, List<String> values) {
        return new RecordParam(
                row.getParamId(),
                row.getSite(),
                row.getType(),
                row.getName(),
                row.getUsed(),
                row.getFlags(),
                values);
    }
}
