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
package org.zaproxy.addon.commonlib.gspm;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.dataformat.yaml.YAMLMapper;
import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Consumer;
import lombok.Getter;
import lombok.Setter;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.Plugin.AlertThreshold;
import org.parosproxy.paros.core.scanner.Plugin.AttackStrength;

/**
 * A named scan policy that stores a list of {@link GspmRuleSet} entries.
 *
 * <p>When the registry resolves effective configuration for a rule it iterates all rule sets in
 * order; the <em>last</em> match wins (later entries take precedence over earlier ones). This
 * allows a catch-all rule set at index 0 to provide policy-wide defaults that are overridden by
 * tag-scoped or per-rule sets that appear later in the list.
 *
 * <p>Policy files are persisted as YAML with the extension {@value #EXTENSION} in {@link
 * Constant#getPoliciesDir()}.
 *
 * @since 1.45.0
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public class GspmPolicy {

    /** File extension used for persisted policy files. */
    public static final String EXTENSION = ".policy2";

    /** Characters not allowed in a policy name. */
    public static final String ILLEGAL_POLICY_NAME_CHRS = "/`?*\\<>|\":\t\n\r";

    public static final YAMLMapper YAML_MAPPER;

    static {
        YAML_MAPPER = YAMLMapper.builder().build();
        YAML_MAPPER.findAndRegisterModules();
    }

    @Getter private String name;
    @Getter private List<GspmRuleSet> ruleSets = new ArrayList<>();

    /**
     * Base name of the persisted file (without {@link #EXTENSION}), which may differ from {@link
     * #name} when the display name contains characters that are unsafe in file paths (e.g. {@code
     * /}). Not written to YAML; set from the source file on load or migration.
     */
    @JsonIgnore @Setter private String fileName;

    /** The file this policy was loaded from, or last saved to. */
    @JsonIgnore @Getter private File file;

    /**
     * The legacy ({@code .policy}) file this policy was migrated from, to remove it with the policy
     * (otherwise it would be migrated again), {@code null} if not migrated.
     */
    @JsonIgnore @Getter @Setter private File legacyFile;

    /** Notified after this policy is saved, set by the registry the policy is added to. */
    @JsonIgnore private Consumer<GspmPolicy> saveListener;

    /**
     * Creates a new policy with the given name.
     *
     * @throws NullPointerException if {@code name} is {@code null}
     * @throws IllegalArgumentException if {@code name} is blank
     */
    @JsonCreator
    public GspmPolicy(@JsonProperty("name") String name) {
        this.name = Objects.requireNonNull(name, "name must not be null");
        if (name.isBlank()) {
            throw new IllegalArgumentException("Policy name must not be blank");
        }
    }

    /**
     * Renames this policy, without changing the file it is persisted to.
     *
     * <p>Callers that need to keep a {@code GspmRegistry} in sync (which indexes policies by name)
     * should use {@code GspmRegistry#renamePolicy(String, String)} instead of calling this
     * directly.
     *
     * @throws NullPointerException if {@code name} is {@code null}
     * @throws IllegalArgumentException if {@code name} is blank
     */
    public void setName(String name) {
        Objects.requireNonNull(name, "name must not be null");
        if (name.isBlank()) {
            throw new IllegalArgumentException("Policy name must not be blank");
        }
        this.name = name;
    }

    /**
     * Returns {@code true} if {@code name} does not contain any of {@link
     * #ILLEGAL_POLICY_NAME_CHRS}. Used to validate names entered interactively, e.g. in {@code
     * GspmPolicyManagerDialog}; not enforced by this constructor since a policy's display {@link
     * #getName() name} may legitimately contain such characters (e.g. {@code /}), with {@link
     * #getFileName() fileName} holding the sanitized on-disk name.
     */
    public static boolean isLegalPolicyName(String name) {
        for (int i = 0; i < name.length(); i++) {
            if (ILLEGAL_POLICY_NAME_CHRS.indexOf(name.charAt(i)) >= 0) {
                return false;
            }
        }
        return true;
    }

    /**
     * Returns the base file name used when persisting this policy (without extension). Defaults to
     * {@link #getName()} when no explicit file name has been set.
     */
    public String getFileName() {
        return fileName != null ? fileName : name;
    }

    /**
     * Returns a deep copy of the rule sets, for example to restore them later with {@link
     * #setRuleSets(List)}.
     *
     * @throws UncheckedIOException if the rule sets could not be copied.
     */
    public List<GspmRuleSet> copyRuleSets() {
        try {
            return YAML_MAPPER.readValue(
                    YAML_MAPPER.writeValueAsString(ruleSets),
                    new TypeReference<List<GspmRuleSet>>() {});
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** Replaces the rule sets list. */
    public void setRuleSets(List<GspmRuleSet> ruleSets) {
        this.ruleSets = ruleSets != null ? ruleSets : new ArrayList<>();
    }

    /**
     * Appends a new rule set to the end of the list, giving it the highest precedence under
     * last-match-wins semantics — the same position new per-rule overrides are given by {@link
     * #resolveRuleSetForOverride}.
     */
    public void addRuleSet(GspmRuleSet rs) {
        ruleSets.add(rs);
    }

    /**
     * Removes a rule set from the list.
     *
     * @return {@code true} if the rule set was present and removed
     */
    public boolean removeRuleSet(GspmRuleSet rs) {
        return ruleSets.remove(rs);
    }

    /**
     * Swaps {@code rs} with its neighbour {@code delta} positions away (e.g. {@code -1} to move it
     * up, {@code 1} to move it down), changing its precedence under last-match-wins semantics.
     * No-op if {@code rs} isn't in the list, or the target position is out of range.
     */
    public void moveRuleSet(GspmRuleSet rs, int delta) {
        int index = ruleSets.indexOf(rs);
        int target = index + delta;
        if (index < 0 || target < 0 || target >= ruleSets.size()) {
            return;
        }
        Collections.swap(ruleSets, index, target);
    }

    /**
     * Returns the next auto-incrementing default name for a new rule set in this policy, e.g.
     * {@code "Rule Set 1"}, then {@code "Rule Set 2"}, and so on — one higher than the highest
     * number already used by an existing rule set matching the same {@code
     * commonlib.gspm.ruleset.name.default} pattern. Used both to name rule sets that come from an
     * import with no name of their own, and to pre-fill the name field when adding a new rule set
     * interactively.
     */
    public String nextDefaultRuleSetName() {
        int max = 0;
        for (GspmRuleSet rs : ruleSets) {
            Integer n = parseDefaultRuleSetNumber(rs.getName());
            if (n != null) {
                max = Math.max(max, n);
            }
        }
        return Constant.messages.getString("commonlib.gspm.ruleset.name.default", max + 1);
    }

    /**
     * Assigns a generated {@link #nextDefaultRuleSetName() default name} to every rule set in this
     * policy that {@link GspmRuleSet#needsDefaultName() needs one} — i.e. has no name and would
     * otherwise be shown under the misleading "Catch-all" display fallback (a tag/status-scoped
     * rule set, or a multi-rule override group, with no category). Rule sets that already display
     * fine without a name (a true catch-all, a phase/category scope, or a single-rule override) are
     * left alone.
     *
     * <p>Called after {@link #load(File) loading} or importing a policy, so hand-edited or
     * externally authored files end up with sensible names too, not just rule sets created
     * interactively (which already get one from {@link #nextDefaultRuleSetName()} via the Add Rule
     * Set dialog).
     */
    public void assignDefaultNamesToAmbiguousRuleSets() {
        for (GspmRuleSet rs : ruleSets) {
            if (rs.needsDefaultName()) {
                rs.setName(nextDefaultRuleSetName());
            }
        }
    }

    /**
     * Returns the number carried by {@code name} if it matches the {@code
     * commonlib.gspm.ruleset.name.default} pattern (i.e. the literal text before its {@code {0}}
     * placeholder, followed by an integer), or {@code null} otherwise — e.g. for a name that isn't
     * one of ours, or one a user has since appended text to (like {@code "Rule Set 5 (copy)"}).
     */
    private static Integer parseDefaultRuleSetNumber(String name) {
        if (name == null) {
            return null;
        }
        String pattern = Constant.messages.getString("commonlib.gspm.ruleset.name.default");
        int placeholder = pattern.indexOf("{0}");
        if (placeholder < 0 || !name.startsWith(pattern.substring(0, placeholder))) {
            return null;
        }
        try {
            return Integer.parseInt(name.substring(placeholder).trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /**
     * Returns the effective {@link AlertThreshold} for the given rule by iterating all rule sets in
     * order; the last matching rule set whose threshold string is non-null wins.
     *
     * @return the effective threshold, or empty if no rule set matches with a non-null threshold
     */
    public Optional<AlertThreshold> getEffectiveThreshold(GspmRule rule) {
        GspmRuleSet rs = getEffectiveThresholdRuleSet(rule).orElse(null);
        return rs == null ? Optional.empty() : Optional.of(rs.getThresholdEnum());
    }

    /**
     * Returns the rule set responsible for the given rule's {@link #getEffectiveThreshold(GspmRule)
     * effective threshold} — i.e. the same last-match-wins rule set {@code
     * getEffectiveThreshold(rule)} takes its value from — or empty if none matches with a non-null
     * threshold. Used to show the user which rule set is responsible for a rule's current
     * enabled/disabled state (a threshold of {@link AlertThreshold#OFF} disables it).
     */
    public Optional<GspmRuleSet> getEffectiveThresholdRuleSet(GspmRule rule) {
        GspmRuleSet result = null;
        for (GspmRuleSet rs : ruleSets) {
            if (rs.getThreshold() != null && rs.matches(rule)) {
                result = rs;
            }
        }
        return Optional.ofNullable(result);
    }

    /**
     * Returns the effective {@link AttackStrength} for the given rule by iterating all rule sets in
     * order; the last matching rule set whose strength string is non-null wins.
     *
     * @return the effective strength, or empty if no rule set matches with a non-null strength
     */
    public Optional<AttackStrength> getEffectiveStrength(GspmRule rule) {
        AttackStrength result = null;
        for (GspmRuleSet rs : ruleSets) {
            if (rs.getStrength() != null && rs.matches(rule)) {
                result = rs.getStrengthEnum();
            }
        }
        return Optional.ofNullable(result);
    }

    /**
     * Sets the threshold for a specific rule.
     *
     * <p>If the rule already solely owns a rule set, or an override for it already resolves to the
     * same (threshold, strength) pair this would produce, that rule set is reused in place.
     * Otherwise, if another rule-only rule set already has exactly the resulting pair, this rule is
     * added to it instead of creating a duplicate — so several rules given the same override
     * collapse into one shared rule set. If the rule was sharing a rule set that needs a genuinely
     * different pair, it is detached from that rule set first (see {@link
     * #detachRuleFromAnyGroup(int)}) so the change never leaks onto the rules it was sharing with.
     * Only once none of those apply is a brand new dedicated rule set created, appended to the end
     * of the list so it overrides any catch-all or tag-scoped entries.
     *
     * <p>Passing {@code null} clears the per-rule threshold override; if the rule set then has
     * neither a threshold nor a strength override, it is removed entirely rather than left behind
     * as a dead entry.
     */
    public void setRuleThreshold(int id, String ruleName, AlertThreshold threshold) {
        String newValue = threshold == null ? null : threshold.name();
        GspmRuleSet rs = resolveRuleSetForOverride(id, ruleName, true, newValue);
        rs.setThreshold(newValue);
        removeIfEmptyPerRuleRuleSet(rs);
    }

    /**
     * Sets the strength for a specific rule. See {@link #setRuleThreshold} for how an existing rule
     * set is reused, shared, or split.
     *
     * <p>Passing {@code null} clears the per-rule strength override; if the rule set then has
     * neither a threshold nor a strength override, it is removed entirely rather than left behind
     * as a dead entry.
     */
    public void setRuleStrength(int id, String ruleName, AttackStrength strength) {
        String newValue = strength == null ? null : strength.name();
        GspmRuleSet rs = resolveRuleSetForOverride(id, ruleName, false, newValue);
        rs.setStrength(newValue);
        removeIfEmptyPerRuleRuleSet(rs);
    }

    /**
     * Removes the threshold override of the given rule, wherever it is defined, so it falls back to
     * the resolved category/catch-all default.
     *
     * <p>Unlike {@link #setRuleThreshold}, this also handles rule sets shared by several rules (as
     * created by legacy policy migration): the rule is taken out of the shared rule set, keeping
     * its strength override (if any) in a rule set of its own, and the other rules are unaffected.
     *
     * @param id the ID of the rule.
     */
    public void clearRuleThreshold(int id) {
        clearRuleSetting(id, true);
    }

    /**
     * Removes the strength override of the given rule, wherever it is defined, so it falls back to
     * the resolved category/catch-all default.
     *
     * <p>Same as {@link #clearRuleThreshold(int)}, but for the strength.
     *
     * @param id the ID of the rule.
     */
    public void clearRuleStrength(int id) {
        clearRuleSetting(id, false);
    }

    private void clearRuleSetting(int id, boolean threshold) {
        for (int i = 0; i < ruleSets.size(); i++) {
            GspmRuleSet rs = ruleSets.get(i);
            List<GspmRuleRef> refs = rs.getRules();
            if (refs == null || (threshold ? rs.getThreshold() : rs.getStrength()) == null) {
                continue;
            }
            GspmRuleRef ref = refs.stream().filter(r -> r.getId() == id).findFirst().orElse(null);
            if (ref == null) {
                continue;
            }
            // The other setting of the rule, if any, is kept in a rule set of its own.
            String otherSetting = threshold ? rs.getStrength() : rs.getThreshold();
            if (refs.size() == 1) {
                if (threshold) {
                    rs.setThreshold(null);
                } else {
                    rs.setStrength(null);
                }
                if (rs.getThreshold() == null && rs.getStrength() == null) {
                    ruleSets.remove(i--);
                }
                continue;
            }
            refs.remove(ref);
            if (otherSetting != null) {
                GspmRuleSet own = new GspmRuleSet();
                own.addRule(new GspmRuleRef(ref.getId(), ref.getName()));
                if (threshold) {
                    own.setStrength(otherSetting);
                } else {
                    own.setThreshold(otherSetting);
                }
                // Keeps the position, so the precedence is the same.
                ruleSets.add(++i, own);
            }
        }
    }

    /**
     * Removes any threshold/strength override for the given rule id, so it falls back to the
     * resolved category/catch-all default. No-op if no override exists for this rule id.
     */
    public void clearRuleOverride(int id) {
        detachRuleFromAnyGroup(id);
    }

    /**
     * Returns the policy-level default threshold from the first catch-all rule set, or empty if
     * none exists or the catch-all has no threshold set.
     */
    @JsonIgnore
    public Optional<AlertThreshold> getDefaultThreshold() {
        GspmRuleSet catchAll = findCatchAllRuleSet();
        if (catchAll == null || catchAll.getThreshold() == null) {
            return Optional.empty();
        }
        return Optional.of(catchAll.getThresholdEnum());
    }

    /**
     * Sets the policy-level default threshold on the catch-all rule set, creating one at index 0 if
     * needed. Passing {@code null} clears the threshold string on the catch-all.
     */
    public void setDefaultThreshold(AlertThreshold t) {
        GspmRuleSet catchAll = getOrCreateCatchAllRuleSet();
        catchAll.setThresholdEnum(t);
    }

    /**
     * Returns the policy-level default attack strength from the first catch-all rule set, or empty
     * if none exists or the catch-all has no strength set.
     */
    @JsonIgnore
    public Optional<AttackStrength> getDefaultStrength() {
        GspmRuleSet catchAll = findCatchAllRuleSet();
        if (catchAll == null || catchAll.getStrength() == null) {
            return Optional.empty();
        }
        return Optional.of(catchAll.getStrengthEnum());
    }

    /**
     * Sets the policy-level default attack strength on the catch-all rule set, creating one at
     * index 0 if needed. Passing {@code null} clears the strength string on the catch-all.
     */
    public void setDefaultStrength(AttackStrength s) {
        GspmRuleSet catchAll = getOrCreateCatchAllRuleSet();
        catchAll.setStrengthEnum(s);
    }

    /**
     * Saves this policy to a YAML file in {@link Constant#getPoliciesDir()}.
     *
     * @throws IOException if the file cannot be written
     */
    public void save() throws IOException {
        save(Constant.getPoliciesDir().toPath());
    }

    /**
     * Saves this policy to a YAML file in the given directory.
     *
     * <p>Uses {@link #getFileName()} for the file base name so the on-disk name can differ from the
     * display {@link #getName()}.
     *
     * <p>Written while holding the lock of this policy, the listener is notified after.
     *
     * @throws IOException if the file cannot be written
     */
    public void save(Path path) throws IOException {
        synchronized (this) {
            File target = new File(path.toString(), getFileName() + EXTENSION);
            YAML_MAPPER.writerWithDefaultPrettyPrinter().writeValue(target, this);
            this.file = target;
        }
        Consumer<GspmPolicy> listener = saveListener;
        if (listener != null) {
            listener.accept(this);
        }
    }

    /**
     * Sets the listener notified after this policy is saved.
     *
     * @param saveListener the listener, or {@code null} to remove it.
     */
    void setSaveListener(Consumer<GspmPolicy> saveListener) {
        this.saveListener = saveListener;
    }

    /**
     * Loads a policy from the given YAML file.
     *
     * <p>Records the file's base name via {@link #setFileName(String)} so later saves reuse the
     * same file rather than deriving a path from {@link #getName()}, and remembers {@code file}
     * itself so it can later be removed via {@link #deleteFile()}. Also {@link
     * #assignDefaultNamesToAmbiguousRuleSets() assigns default names} to any loaded rule set that
     * needs one — covers hand-edited or externally authored files, not just ones round-tripped
     * through this application.
     *
     * @throws IOException if the file cannot be read or parsed
     */
    public static GspmPolicy load(File file) throws IOException {
        GspmPolicy policy = YAML_MAPPER.readValue(file, GspmPolicy.class);
        String loadedName = file.getName();
        if (loadedName.endsWith(EXTENSION)) {
            policy.setFileName(loadedName.substring(0, loadedName.length() - EXTENSION.length()));
        }
        policy.file = file;
        policy.assignDefaultNamesToAmbiguousRuleSets();
        return policy;
    }

    /**
     * Deletes the file this policy was loaded from or last saved to.
     *
     * <p>No-op (returning {@code true}) if this policy has never been saved or loaded, or if the
     * file does not exist. {@link #getFile()} is only cleared when deletion actually succeeds, so a
     * failure (e.g. the file is locked or read-only) doesn't cause this policy to "forget" a file
     * that's still on disk.
     *
     * @return {@code true} if the file was deleted, or there was nothing to delete
     */
    public boolean deleteFile() {
        if (file == null) {
            return true;
        }
        if (!file.delete() && file.exists()) {
            return false;
        }
        file = null;
        return true;
    }

    /**
     * Returns the existing rule set whose {@code category} field matches {@code categoryKey}, or
     * {@code null} if none exists. Passing {@code "all"} (or {@code null}) returns the catch-all.
     */
    GspmRuleSet findCategoryRuleSet(String categoryKey) {
        if (categoryKey == null || GspmRuleSet.ALL_CATEGORY.equalsIgnoreCase(categoryKey)) {
            return findCatchAllRuleSet();
        }
        for (GspmRuleSet rs : ruleSets) {
            boolean noRules = rs.getRules() == null || rs.getRules().isEmpty();
            boolean noTags = rs.getTags() == null || rs.getTags().isEmpty();
            if (noRules
                    && noTags
                    && rs.getStatus() == null
                    && categoryKey.equals(rs.getCategory())) {
                return rs;
            }
        }
        return null;
    }

    /**
     * Returns {@code true} if a rule set already exists for {@code categoryKey} (or for the
     * catch-all, when passing {@code "all"} or {@code null}).
     */
    public boolean hasCategoryRuleSet(String categoryKey) {
        return findCategoryRuleSet(categoryKey) != null;
    }

    /**
     * Returns the rule set for {@code categoryKey}, creating one if it does not exist. Rule sets
     * are kept in ascending order of category-key {@link #specificity(String)} so that more
     * specific categories appear later and win under last-match semantics. Per-rule rule sets
     * always remain at the end.
     */
    public GspmRuleSet findOrCreateCategoryRuleSet(String categoryKey) {
        if (categoryKey == null || GspmRuleSet.ALL_CATEGORY.equalsIgnoreCase(categoryKey)) {
            return getOrCreateCatchAllRuleSet();
        }
        GspmRuleSet existing = findCategoryRuleSet(categoryKey);
        if (existing != null) {
            return existing;
        }
        GspmRuleSet newRs = new GspmRuleSet();
        newRs.setCategory(categoryKey);
        // Find insertion point: after all less-or-equally-specific category ruleSets but before
        // the first per-rule ruleSet.
        int insertIdx = 0;
        int newSpecificity = specificity(categoryKey);
        for (int i = 0; i < ruleSets.size(); i++) {
            GspmRuleSet rs = ruleSets.get(i);
            if (rs.getRules() != null && !rs.getRules().isEmpty()) {
                break; // stop before per-rule ruleSets
            }
            if (specificity(rs.getCategory()) <= newSpecificity) {
                insertIdx = i + 1;
            }
        }
        ruleSets.add(insertIdx, newRs);
        return newRs;
    }

    /**
     * Returns a specificity score used to order category-scoped rule sets so more specific ones win
     * under last-match semantics: the catch-all ({@code null}/{@code "all"}) is least specific,
     * then each further segment of a {@link GspmRuleSet#ruleCategoryKey(GspmRule) category key}
     * makes it more specific, e.g. {@code "phase.active"} → 1, {@code "phase.active.browser"} → 2.
     */
    private static int specificity(String categoryKey) {
        if (categoryKey == null || GspmRuleSet.ALL_CATEGORY.equalsIgnoreCase(categoryKey)) {
            return 0;
        }
        return (int) categoryKey.chars().filter(c -> c == '.').count();
    }

    /**
     * Returns the threshold set on the rule set for {@code categoryKey}, or empty if no rule set
     * exists for that category or it has no threshold configured.
     */
    public Optional<AlertThreshold> getCategoryThreshold(String categoryKey) {
        GspmRuleSet rs = findCategoryRuleSet(categoryKey);
        if (rs == null || rs.getThreshold() == null) {
            return Optional.empty();
        }
        return Optional.of(rs.getThresholdEnum());
    }

    /**
     * Returns the strength set on the rule set for {@code categoryKey}, or empty if no rule set
     * exists for that category or it has no strength configured.
     */
    public Optional<AttackStrength> getCategoryStrength(String categoryKey) {
        GspmRuleSet rs = findCategoryRuleSet(categoryKey);
        if (rs == null || rs.getStrength() == null) {
            return Optional.empty();
        }
        return Optional.of(rs.getStrengthEnum());
    }

    /**
     * Returns the first catch-all rule set, or {@code null} if none exists — unlike {@link
     * #findOrCreateCategoryRuleSet}/{@link #getOrCreateCatchAllRuleSet}, never creates one, so it's
     * safe to call from a read-only view (e.g. to show its {@link GspmRuleSet#getName()
     * name}/display as the fallback "responsible" rule set for a rule with no more specific
     * override).
     */
    public GspmRuleSet findCatchAllRuleSet() {
        for (GspmRuleSet rs : ruleSets) {
            if (rs.isCatchAll()) {
                return rs;
            }
        }
        return null;
    }

    /** Returns the first catch-all rule set, inserting a new empty one at index 0 if needed. */
    private GspmRuleSet getOrCreateCatchAllRuleSet() {
        GspmRuleSet existing = findCatchAllRuleSet();
        if (existing != null) {
            return existing;
        }
        GspmRuleSet newCatchAll = new GspmRuleSet();
        ruleSets.add(0, newCatchAll);
        return newCatchAll;
    }

    /**
     * Resolves the rule set that should carry a per-rule override for {@code id} on the dimension
     * identified by {@code isThreshold} (threshold when {@code true}, strength when {@code false}),
     * given the new value for that dimension ({@code newValue}, or {@code null} to clear it, which
     * is handled up front by {@link #splitDimensionOut}).
     *
     * <p>Resolution is last-match-wins per dimension, and only the rule's id is known here (not the
     * rule itself), so later tag/category/status/catch-all rule sets may or may not match it. The
     * override is therefore only applied in place when no such later rule set exists (see {@link
     * #onlyRuleOnlyGroupsFollow(int)}); otherwise it is appended to the end so it wins. Values of
     * the dimension not being edited are never copied from a rule set that a later one could
     * shadow. In more detail, with {@code last} being the last rule set explicitly listing {@code
     * id}:
     *
     * <ol>
     *   <li>If {@code last} solely owns {@code id}, it is reused (moved to the end first if a later
     *       rule set could shadow it).
     *   <li>If {@code last} is a shared rule-only group that nothing but rule-only groups follow,
     *       it already carries the winning values: it is reused as-is when it already has the
     *       requested value, otherwise {@code id} is detached from it into a new rule set that
     *       keeps its value for the other dimension.
     *   <li>Otherwise (a later rule set could shadow {@code last}), when setting a value a new rule
     *       set for just {@code id} is appended with only the requested dimension, leaving the
     *       other dimension as it resolved before.
     * </ol>
     *
     * In the last two cases an existing rule-only rule set with exactly the resulting pair is
     * reused instead of creating a duplicate, if nothing but rule-only groups follows it.
     */
    private GspmRuleSet resolveRuleSetForOverride(
            int id, String ruleName, boolean isThreshold, String newValue) {
        if (newValue == null) {
            // Clearing: drop the dimension from every rule set listing id (not just the last),
            // keeping the other dimension in place. Nothing is left to carry the override, so
            // hand back a detached rule set for the caller to blank.
            splitDimensionOut(id, isThreshold);
            return new GspmRuleSet();
        }

        int lastIdx = -1;
        for (int i = 0; i < ruleSets.size(); i++) {
            if (hasRuleRef(ruleSets.get(i), id)) {
                lastIdx = i;
            }
        }

        String finalThreshold = isThreshold ? newValue : null;
        String finalStrength = isThreshold ? null : newValue;
        if (lastIdx >= 0) {
            GspmRuleSet last = ruleSets.get(lastIdx);
            boolean tailSafe = isRuleOnlyGroup(last) && onlyRuleOnlyGroupsFollow(lastIdx);
            List<GspmRuleRef> refs = last.getRules();
            if (refs.size() == 1) {
                boolean otherSet = (isThreshold ? last.getStrength() : last.getThreshold()) != null;
                if (tailSafe || !otherSet) {
                    if (!tailSafe) {
                        ruleSets.remove(lastIdx);
                        ruleSets.add(last);
                    }
                    return last;
                }
                // The untouched dimension may be shadowed by a later rule set, so moving this one
                // to the end would change it. Keep it in place and let the edit win via a new
                // rule set carrying only the edited dimension.
                if (isThreshold) {
                    last.setThreshold(null);
                } else {
                    last.setStrength(null);
                }
                GspmRuleSet edit = new GspmRuleSet();
                edit.addRule(new GspmRuleRef(id, ruleName));
                ruleSets.add(edit);
                return edit;
            }
            if (tailSafe) {
                if (Objects.equals(
                        isThreshold ? last.getThreshold() : last.getStrength(), newValue)) {
                    return last;
                }
                finalThreshold = isThreshold ? newValue : last.getThreshold();
                finalStrength = isThreshold ? last.getStrength() : newValue;
                refs.removeIf(ref -> ref.getId() == id);
            }
        }

        if (finalThreshold != null || finalStrength != null) {
            for (int i = 0; i < ruleSets.size(); i++) {
                GspmRuleSet rs = ruleSets.get(i);
                if (isRuleOnlyGroup(rs)
                        && !hasRuleRef(rs, id)
                        && Objects.equals(rs.getThreshold(), finalThreshold)
                        && Objects.equals(rs.getStrength(), finalStrength)
                        && onlyRuleOnlyGroupsFollow(i)) {
                    rs.addRule(new GspmRuleRef(id, ruleName));
                    return rs;
                }
            }
        }

        GspmRuleSet newRs = new GspmRuleSet();
        newRs.addRule(new GspmRuleRef(id, ruleName));
        newRs.setThreshold(finalThreshold);
        newRs.setStrength(finalStrength);
        ruleSets.add(newRs);
        return newRs;
    }

    /**
     * Returns {@code true} if every rule set after {@code index} is {@link #isRuleOnlyGroup
     * rule-only}. Such rule sets can't match a rule that isn't in their explicit list, so adding a
     * rule to the group at {@code index} can't be overridden by a later tag, category, status or
     * catch-all rule set that would otherwise win under last-match-wins.
     */
    private boolean onlyRuleOnlyGroupsFollow(int index) {
        for (int i = index + 1; i < ruleSets.size(); i++) {
            if (!isRuleOnlyGroup(ruleSets.get(i))) {
                return false;
            }
        }
        return true;
    }

    /** Returns {@code true} if {@code rs}'s explicit rules list references {@code id}. */
    private static boolean hasRuleRef(GspmRuleSet rs, int id) {
        List<GspmRuleRef> refs = rs.getRules();
        if (refs == null) {
            return false;
        }
        for (GspmRuleRef ref : refs) {
            if (ref.getId() == id) {
                return true;
            }
        }
        return false;
    }

    /**
     * Returns {@code true} if {@code rs} matches purely by a non-empty explicit rules list — no
     * tags, category, or status — making it safe to add another rule id to without changing what it
     * matches beyond that one extra rule.
     */
    private static boolean isRuleOnlyGroup(GspmRuleSet rs) {
        List<GspmRuleRef> refs = rs.getRules();
        return refs != null
                && !refs.isEmpty()
                && (rs.getTags() == null || rs.getTags().isEmpty())
                && rs.getCategory() == null
                && rs.getStatus() == null;
    }

    /**
     * Removes {@code id} from whatever rule set currently references it in its explicit rules list
     * (regardless of any tags/category/status also present, e.g. on a legacy-migrated rule set),
     * deleting that rule set once it no longer references any rule. No-op if not found.
     */
    private void detachRuleFromAnyGroup(int id) {
        Iterator<GspmRuleSet> it = ruleSets.iterator();
        while (it.hasNext()) {
            GspmRuleSet rs = it.next();
            List<GspmRuleRef> refs = rs.getRules();
            if (refs == null || refs.isEmpty()) {
                continue;
            }
            if (refs.removeIf(ref -> ref.getId() == id) && refs.isEmpty()) {
                it.remove();
            }
        }
    }

    /**
     * Clears the {@code isThreshold} dimension (threshold when {@code true}, else strength) for
     * {@code id} in every rule set that explicitly lists it, keeping its value for the other
     * dimension. A shared rule set loses {@code id}, which gets its own rule set right after it
     * (preserving precedence) holding only the other dimension; a rule set left with no value is
     * removed.
     */
    private void splitDimensionOut(int id, boolean isThreshold) {
        for (int i = 0; i < ruleSets.size(); i++) {
            GspmRuleSet rs = ruleSets.get(i);
            List<GspmRuleRef> refs = rs.getRules();
            if (refs == null) {
                continue;
            }
            GspmRuleRef ref = null;
            for (GspmRuleRef r : refs) {
                if (r.getId() == id) {
                    ref = r;
                    break;
                }
            }
            if (ref == null) {
                continue;
            }
            String threshold = isThreshold ? null : rs.getThreshold();
            String strength = isThreshold ? rs.getStrength() : null;
            if (refs.size() == 1) {
                rs.setThreshold(threshold);
                rs.setStrength(strength);
                if (threshold == null && strength == null) {
                    ruleSets.remove(i--);
                }
                continue;
            }
            refs.remove(ref);
            if (threshold != null || strength != null) {
                GspmRuleSet split = new GspmRuleSet();
                split.addRule(ref);
                split.setThreshold(threshold);
                split.setStrength(strength);
                ruleSets.add(++i, split);
            }
        }
    }

    /**
     * Removes {@code rs} (a per-rule rule set returned by {@link #resolveRuleSetForOverride}) if it
     * no longer has a threshold or strength override, so cleared overrides don't linger as dead
     * entries in the saved policy.
     */
    private void removeIfEmptyPerRuleRuleSet(GspmRuleSet rs) {
        if (rs.getThreshold() == null && rs.getStrength() == null) {
            ruleSets.remove(rs);
        }
    }
}
