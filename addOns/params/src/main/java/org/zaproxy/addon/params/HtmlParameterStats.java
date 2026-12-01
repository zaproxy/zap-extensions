/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2011 The ZAP Development Team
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
package org.zaproxy.addon.params;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.parosproxy.paros.network.HtmlParameter;
import org.zaproxy.addon.params.internal.db.ParamsDao;

public class HtmlParameterStats implements Comparable<HtmlParameterStats> {
    /** The number of uses after which the persisted usage count is refreshed. */
    private static final int USED_FLUSH_INTERVAL = 100;

    private long id = -1;
    private String site;
    private String name;
    private HtmlParameter.Type type;
    private int timesUsed = 0;
    private Set<String> flags = Collections.synchronizedSet(new HashSet<>());
    private Set<String> values = Collections.synchronizedSet(new LinkedHashSet<>());

    /** New values not yet written to the database. */
    private final List<String> pendingValues = new ArrayList<>();

    private int persistedUsed;
    private boolean flagsDirty;

    public HtmlParameterStats(
            String site, String name, HtmlParameter.Type type, String value, Set<String> flags) {
        this.site = site;
        this.name = name;
        this.type = type;
        this.addValue(value);
        this.flags = flags;
        this.incTimesUsed();
    }

    public HtmlParameterStats(
            long id,
            String site,
            String name,
            String type,
            int timesUsed,
            Set<String> values,
            Set<String> flags) {
        this.id = id;
        this.site = site;
        this.name = name;
        this.type = HtmlParameter.Type.valueOf(type);
        this.timesUsed = timesUsed;
        this.values = Collections.synchronizedSet(new LinkedHashSet<>(values));
        this.flags = flags;
        this.persistedUsed = timesUsed;
    }

    public long getId() {
        return id;
    }

    public void setId(long id) {
        this.id = id;
    }

    public String getSite() {
        return site;
    }

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }

    public HtmlParameter.Type getType() {
        return type;
    }

    public void setType(HtmlParameter.Type type) {
        this.type = type;
    }

    public int getTimesUsed() {
        return timesUsed;
    }

    public void incTimesUsed() {
        this.timesUsed++;
    }

    public Set<String> getValues() {
        return values;
    }

    /**
     * Adds the given value, unless already present or the {@link ParamsDao#MAX_VALUES} cap was
     * reached.
     *
     * @return {@code true} if the value was added, {@code false} otherwise.
     */
    public boolean addValue(String value) {
        if (value == null) {
            value = "";
        }
        if (value.length() > ParamsDao.MAX_VALUE_LENGTH) {
            value = value.substring(0, ParamsDao.MAX_VALUE_LENGTH);
        }
        synchronized (values) {
            if (values.size() >= ParamsDao.MAX_VALUES || !values.add(value)) {
                return false;
            }
        }
        synchronized (this) {
            pendingValues.add(value);
        }
        return true;
    }

    /** Tells whether the cap was reached, in which case further values are not retained. */
    public boolean isValuesCapped() {
        return values.size() >= ParamsDao.MAX_VALUES;
    }

    /** Gets a snapshot of the retained values, in the order they were seen. */
    public List<String> getValuesList() {
        synchronized (values) {
            return new ArrayList<>(values);
        }
    }

    /** Gets (and forgets) the values that still need to be written to the database. */
    public synchronized List<String> drainPendingValues() {
        List<String> drained = new ArrayList<>(pendingValues);
        pendingValues.clear();
        return drained;
    }

    /** Tells whether the parent database row needs to be updated (flags changed, usage drift). */
    public synchronized boolean needsUpdate() {
        return flagsDirty || timesUsed - persistedUsed >= USED_FLUSH_INTERVAL;
    }

    /** Tells whether there are changes that were not written to the database. */
    public synchronized boolean hasUnsavedChanges() {
        return flagsDirty || timesUsed != persistedUsed || !pendingValues.isEmpty();
    }

    /** Records that the current usage count and flags were written to the database. */
    public synchronized void markPersisted() {
        persistedUsed = timesUsed;
        flagsDirty = false;
    }

    public String getValuesSummary() {
        StringBuilder sb = new StringBuilder();
        for (String value : values) {
            if (sb.length() > 0) {
                sb.append(", ");
            }
            sb.append(value);
            if (sb.length() > 250) {
                break;
            }
        }
        return sb.toString();
    }

    public Set<String> getFlags() {
        return flags;
    }

    public synchronized void addFlag(String flag) {
        this.flags.add(flag);
        flagsDirty = true;
    }

    public String getAllFlags() {
        StringBuilder sb = new StringBuilder();
        for (String flag : flags) {
            if (sb.length() > 0) {
                sb.append(", ");
            }
            sb.append(flag);
            if (sb.length() > 250) {
                break;
            }
        }

        return sb.toString();
    }

    @Override
    public int compareTo(HtmlParameterStats o) {
        if (o == null) {
            return 1;
        }
        int result = this.type.ordinal() - o.getType().ordinal();
        if (result == 0) {
            // Same type
            result = this.name.compareTo(o.getName());
        }
        return result;
    }

    public synchronized void removeFlag(String flag) {
        this.flags.remove(flag);
        flagsDirty = true;
    }
}
