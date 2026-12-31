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
package org.zaproxy.addon.commonlib.gspm.internal;

import java.io.IOException;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.stream.Collectors;
import org.apache.commons.configuration.ConfigurationException;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.core.scanner.Plugin.AlertThreshold;
import org.parosproxy.paros.core.scanner.ScannerParam;
import org.zaproxy.addon.commonlib.gspm.GspmPhase;
import org.zaproxy.addon.commonlib.gspm.GspmPolicy;
import org.zaproxy.addon.commonlib.gspm.GspmRegistry;
import org.zaproxy.addon.commonlib.gspm.GspmRule;
import org.zaproxy.addon.commonlib.gspm.internal.GspmParam.RuleSettings;

/**
 * The default policy of the Global Scan Policy Manager.
 *
 * <p>It is the {@link GspmRegistry#getCurrentPolicy() current policy} of the registry and, when the
 * core uses the GSPM policies, the default active scan policy of the core ({@link
 * ScannerParam#getDefaultPolicy()}), which is persisted, used for the active scans that do not
 * specify a policy and selected by default in the active scan dialog. When the core does not use
 * the GSPM policies it is persisted in the {@link GspmParam}, to not change the core's default
 * policy.
 *
 * <p>The passive scan rules (that is, the rules of {@link GspmPhase#PASSIVE}) are configured as
 * defined by this policy. The settings the rules had when first seen are kept, persisted in the
 * {@link GspmParam} as some rules' owners persist the settings applied (e.g. the client passive
 * scan rules), and used for the rules the policy does not configure, and when stopped, so that the
 * result does not depend on the policies applied before. The policy is applied again in each ZAP
 * session.
 *
 * <p>The first time it is used the settings of the passive scan rules are imported into the default
 * policy, normally the built-in {@link GspmRegistry#getDefaultPolicyName() Default Policy}, so that
 * they do not change.
 */
public class GspmDefaultPolicy implements GspmRegistry.RegistryListener {

    private static final Logger LOGGER = LogManager.getLogger(GspmDefaultPolicy.class);

    private final GspmRegistry registry;
    private final GspmParam param;
    private final Supplier<ScannerParam> scannerParam;

    /** The settings the passive rules had when first seen, by rule ID. */
    private final Map<Integer, RuleSettings> originalSettings = new ConcurrentHashMap<>();

    /** The thread importing a rule, whose save of the policy does not apply it to all the rules. */
    private final ThreadLocal<Boolean> importingRule = ThreadLocal.withInitial(() -> false);

    /** If the settings of the passive scan rules are being imported, in this ZAP session. */
    private volatile boolean importing;

    /**
     * The name of the policy the settings of the passive scan rules are imported into, the default
     * policy when started, even if another is chosen meanwhile.
     */
    private volatile String importPolicyName;

    private volatile boolean started;

    /**
     * Constructs a {@code GspmDefaultPolicy}.
     *
     * @param registry the registry.
     * @param param the param, to know if the passive scan rules were imported.
     * @param scannerParam supplies the active scan options, where the default policy is persisted,
     *     or {@code null} if the core does not use the GSPM policies, for the default policy to be
     *     persisted in the {@code param} instead.
     */
    public GspmDefaultPolicy(
            GspmRegistry registry, GspmParam param, Supplier<ScannerParam> scannerParam) {
        this.registry = Objects.requireNonNull(registry);
        this.param = Objects.requireNonNull(param);
        this.scannerParam = Objects.requireNonNull(scannerParam);
    }

    /**
     * Starts using the default policy, the policies must be already loaded.
     *
     * <p>Sets the default policy from the active scan options, and configures the passive scan
     * rules already registered and the ones registered later. Not started if there are no policies.
     */
    public synchronized void start() {
        if (started) {
            return;
        }
        String name = getPersistedName();
        if (name == null || registry.getPolicy(name) == null) {
            name = GspmRegistry.getDefaultPolicyName();
        }
        if (registry.getPolicy(name) == null) {
            LOGGER.warn("GSPM: no default policy available.");
            return;
        }
        started = true;
        originalSettings.putAll(param.getPassiveOriginalSettings());
        importing = !param.isPassiveImported();
        importPolicyName = name;
        // Set before listening, the policy is applied only after importing the rules.
        registry.setCurrentPolicy(name);
        // Listening before getting the rules, for the ones registered meanwhile to be imported.
        registry.addListener(this);
        if (importing) {
            // Set now as the rules registered later in this session are also imported, cleared if
            // the import fails to be saved, to import them again in the next session.
            param.setPassiveImported();
            importRules(getPassiveRules(), getImportPolicy());
        }
        // Not persisted, the persisted policy might be just missing in this session.
        applyToPassiveRules();
    }

    /**
     * Stops using the default policy, the rules are no longer configured and get back the settings
     * they had when first seen.
     */
    public synchronized void stop() {
        if (!started) {
            return;
        }
        started = false;
        importing = false;
        importPolicyName = null;
        registry.removeListener(this);
        restoreOriginalSettings();
        originalSettings.clear();
    }

    /** Gives the passive rules back the settings they had when first seen. */
    private void restoreOriginalSettings() {
        for (GspmRule rule : registry.getAllRules()) {
            RuleSettings settings = originalSettings.get(rule.getId());
            if (settings != null && isPassive(rule)) {
                apply(rule, settings);
            }
        }
    }

    /**
     * Gets the policy to use when the current one is removed, the built-in default policy or, if
     * missing, the first one.
     *
     * @return the name of the policy, {@code null} if there are no policies.
     */
    private String getFallbackPolicyName() {
        String name = GspmRegistry.getDefaultPolicyName();
        if (registry.getPolicy(name) != null) {
            return name;
        }
        return registry.getAllPolicies().stream().findFirst().map(GspmPolicy::getName).orElse(null);
    }

    /** Tells whether or not the default policy is being used, that is, it was started. */
    public boolean isStarted() {
        return started;
    }

    /**
     * Gets the name of the default policy.
     *
     * @return the name, {@code null} if none.
     */
    public String getName() {
        return registry.getCurrentPolicy();
    }

    /**
     * Sets the default policy.
     *
     * @param name the name of the policy.
     * @throws IllegalArgumentException if the policy does not exist.
     */
    public void setName(String name) {
        if (registry.getPolicy(name) == null) {
            throw new IllegalArgumentException("Unknown policy: " + name);
        }
        synchronized (this) {
            if (!started) {
                // Not started as there were no policies, now there are.
                persist(name);
                start();
                return;
            }
            registry.setCurrentPolicy(name);
        }
    }

    /** Called when the options changed, to follow the default policy set in the options. */
    public void optionsChanged() {
        if (!started) {
            return;
        }
        String name = getPersistedName();
        if (name != null && registry.getPolicy(name) != null) {
            registry.setCurrentPolicy(name);
        }
    }

    @Override
    public void ruleRegistered(GspmRule rule) {
        rulesRegistered(List.of(rule));
    }

    @Override
    public void rulesRegistered(List<GspmRule> rules) {
        if (!started) {
            return;
        }
        List<GspmRule> passiveRules = rules.stream().filter(GspmDefaultPolicy::isPassive).toList();
        if (passiveRules.isEmpty()) {
            return;
        }
        GspmPolicy policy = getPolicy();
        if (policy == null) {
            return;
        }
        if (importing) {
            GspmPolicy importPolicy = getImportPolicy();
            if (importPolicy != null) {
                // All at once, for the policy to be saved just once.
                importRules(passiveRules, importPolicy);
            }
        }
        applyPolicy(policy, passiveRules);
    }

    @Override
    public void ruleUnregistered(GspmRule rule) {
        // The original settings are kept, for when the rule is registered again, e.g. updated.
    }

    /** Gets the policy to import into, {@code null} if removed meanwhile. */
    private GspmPolicy getImportPolicy() {
        String name = importPolicyName;
        return name != null ? registry.getPolicy(name) : null;
    }

    @Override
    public void policyRenamed(String oldName, String newName) {
        if (oldName.equals(importPolicyName)) {
            importPolicyName = newName;
        }
    }

    @Override
    public void policyAdded(GspmPolicy policy) {
        if (started && policy.getName().equals(getName())) {
            applyToPassiveRules();
        }
    }

    @Override
    public void policySaved(GspmPolicy policy) {
        if (started && !importingRule.get() && policy.getName().equals(getName())) {
            applyToPassiveRules();
        }
    }

    @Override
    public void currentPolicyChanged(String policyName) {
        if (!started) {
            return;
        }
        if (policyName == null) {
            // Removed, falls back to another policy, notified again.
            String name = getFallbackPolicyName();
            if (name != null) {
                registry.setCurrentPolicy(name);
            } else {
                restoreOriginalSettings();
            }
            return;
        }
        persist(policyName);
        applyToPassiveRules();
    }

    private GspmPolicy getPolicy() {
        String name = getName();
        return name != null ? registry.getPolicy(name) : null;
    }

    private List<GspmRule> getPassiveRules() {
        return registry.getAllRules().stream().filter(GspmDefaultPolicy::isPassive).toList();
    }

    private void applyToPassiveRules() {
        GspmPolicy policy = getPolicy();
        if (policy != null) {
            applyPolicy(policy, getPassiveRules());
        }
    }

    /**
     * Applies the given policy to the given rules, or the settings the rules had when first seen to
     * the rules the policy does not configure.
     */
    private void applyPolicy(GspmPolicy policy, List<GspmRule> rules) {
        Map<Integer, RuleSettings> newOriginalSettings = new HashMap<>();
        for (GspmRule rule : rules) {
            originalSettings.computeIfAbsent(
                    rule.getId(),
                    id -> {
                        RuleSettings settings =
                                new RuleSettings(rule.isEnabled(), rule.getAlertThreshold());
                        newOriginalSettings.put(id, settings);
                        return settings;
                    });
        }
        if (!newOriginalSettings.isEmpty()) {
            param.addPassiveOriginalSettings(newOriginalSettings);
        }

        Map<GspmRule, RuleSettings> settingsByRule = new LinkedHashMap<>();
        // Read with the lock held, for the policy to not be changed meanwhile.
        synchronized (policy) {
            for (GspmRule rule : rules) {
                Optional<AlertThreshold> threshold = policy.getEffectiveThreshold(rule);
                settingsByRule.put(
                        rule,
                        threshold
                                .map(t -> new RuleSettings(!AlertThreshold.OFF.equals(t), t))
                                .orElseGet(() -> originalSettings.get(rule.getId())));
            }
        }
        // Applied without the lock, the rules' owners might call other add-ons.
        settingsByRule.forEach(GspmDefaultPolicy::apply);
    }

    private static void apply(GspmRule rule, RuleSettings settings) {
        try {
            // Both set, as done by the rules' owners, e.g. OFF and disabled.
            AlertThreshold threshold = settings.threshold();
            if (threshold != null && !threshold.equals(rule.getAlertThreshold())) {
                rule.setAlertThreshold(threshold);
            }
            rule.setEnabled(settings.enabled());
        } catch (Exception e) {
            LOGGER.warn("GSPM: failed to configure the rule {}", rule.getId(), e);
        }
    }

    /**
     * Imports the settings of the given rules into the given policy, if they differ from the ones
     * defined by the policy, saving the policy once if changed.
     */
    private void importRules(List<GspmRule> rules, GspmPolicy policy) {
        boolean changed = false;
        synchronized (policy) {
            Map<String, Map<Integer, GspmRule>> viewsByTool = new HashMap<>();
            for (GspmRule rule : rules) {
                GspmRule view =
                        viewsByTool
                                .computeIfAbsent(rule.getTool(), tool -> getViews(tool, policy))
                                .get(rule.getId());
                if (view != null) {
                    changed |= importRule(rule, view);
                }
            }
        }
        if (!changed) {
            return;
        }
        // Saved without holding the lock, for the listeners to not run with it held.
        importingRule.set(true);
        try {
            policy.save();
        } catch (IOException e) {
            LOGGER.warn(
                    "GSPM: failed to save the imported passive scan rule settings, they will be imported again in the next session:",
                    e);
            // The import does not change the policy if already imported, safe to do again.
            param.clearPassiveImported();
        } finally {
            importingRule.set(false);
        }
    }

    /** Gets the views of the rules of the given tool in the given policy, by rule ID. */
    private Map<Integer, GspmRule> getViews(String tool, GspmPolicy policy) {
        return registry.getRulesByTool(tool, policy.getName()).stream()
                .collect(Collectors.toMap(GspmRule::getId, Function.identity(), (a, b) -> a));
    }

    /**
     * Imports the settings of the given rule into the given view of the rule in the policy.
     *
     * @return {@code true} if the policy was changed, {@code false} otherwise.
     */
    private static boolean importRule(GspmRule rule, GspmRule view) {
        AlertThreshold threshold = rule.getAlertThreshold();
        // A rule with threshold OFF is effectively disabled.
        if (!rule.isEnabled() || AlertThreshold.OFF.equals(threshold)) {
            if (view.isEnabled()) {
                view.setEnabled(false);
                return true;
            }
            return false;
        }
        if (threshold != null && !threshold.equals(view.getAlertThreshold())) {
            view.setAlertThreshold(threshold);
            return true;
        }
        if (!view.isEnabled()) {
            view.setEnabled(true);
            return true;
        }
        return false;
    }

    private String getPersistedName() {
        ScannerParam options = scannerParam.get();
        String name = options != null ? options.getDefaultPolicy() : param.getDefaultPolicyName();
        return name == null || name.isBlank() ? null : name;
    }

    private void persist(String name) {
        ScannerParam options = scannerParam.get();
        if (options == null) {
            param.setDefaultPolicyName(name);
            return;
        }
        if (name.equals(options.getDefaultPolicy())) {
            return;
        }
        options.setDefaultPolicy(name);
        try {
            options.getConfig().save();
        } catch (ConfigurationException e) {
            LOGGER.warn("GSPM: failed to save the default policy:", e);
        }
    }

    private static boolean isPassive(GspmRule rule) {
        return rule.getPhase() == GspmPhase.PASSIVE;
    }
}
