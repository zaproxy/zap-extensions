/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2021 The ZAP Development Team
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
package org.zaproxy.addon.automation.gui;

import com.fasterxml.jackson.core.JsonProcessingException;
import java.awt.BorderLayout;
import java.awt.EventQueue;
import java.awt.GridBagLayout;
import java.awt.Toolkit;
import java.awt.datatransfer.DataFlavor;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;
import java.awt.event.HierarchyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileNotFoundException;
import java.lang.System.Logger.Level;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import javax.swing.BoundedRangeModel;
import javax.swing.Box;
import javax.swing.ImageIcon;
import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextField;
import javax.swing.JToolBar;
import javax.swing.SwingUtilities;
import javax.swing.filechooser.FileFilter;
import javax.swing.tree.DefaultMutableTreeNode;
import javax.swing.tree.TreePath;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.jdesktop.swingx.JXTreeTable;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.AbstractPanel;
import org.parosproxy.paros.view.View;
import org.zaproxy.addon.automation.AutomationEnvironment;
import org.zaproxy.addon.automation.AutomationEventPublisher;
import org.zaproxy.addon.automation.AutomationJob;
import org.zaproxy.addon.automation.AutomationPlan;
import org.zaproxy.addon.automation.AutomationProgress;
import org.zaproxy.addon.automation.ExtensionAutomation;
import org.zaproxy.addon.automation.tests.AbstractAutomationTest;
import org.zaproxy.addon.commonlib.ui.TabbedOutputPanel;
import org.zaproxy.zap.ZAP;
import org.zaproxy.zap.eventBus.Event;
import org.zaproxy.zap.eventBus.EventConsumer;
import org.zaproxy.zap.utils.DisplayUtils;
import org.zaproxy.zap.view.LayoutHelper;

@SuppressWarnings("serial")
public class AutomationPanel extends AbstractPanel implements EventConsumer {

    private static final long serialVersionUID = 1L;

    private static final int PLAN_FILE_FIELD_COLUMNS = 30;

    private static final ImageIcon PLAY_ICON =
            DisplayUtils.getScaledIcon(
                    AutomationPanel.class.getResource("/resource/icon/16/131.png"));
    private static final ImageIcon LOAD_ICON =
            DisplayUtils.getScaledIcon(
                    AutomationPanel.class.getResource("/resource/icon/16/047.png"));
    private static final ImageIcon SAVE_ICON =
            DisplayUtils.getScaledIcon(
                    AutomationPanel.class.getResource("/resource/icon/16/096.png"));
    private static final ImageIcon SAVE_AS_ICON =
            DisplayUtils.getScaledIcon(
                    AutomationPanel.class.getResource(
                            ExtensionAutomation.RESOURCES_DIR + "save-as.png"));
    private static final ImageIcon STOP_ICON =
            DisplayUtils.getScaledIcon(
                    AutomationPanel.class.getResource("/resource/icon/16/142.png"));
    private static final ImageIcon ADD_PLAN_ICON =
            DisplayUtils.getScaledIcon(
                    AutomationPanel.class.getResource(
                            ExtensionAutomation.RESOURCES_DIR + "clipboard--plus.png"));
    private static final ImageIcon LOAD_PLAN_CLIPBOARD_ICON =
            DisplayUtils.getScaledIcon(
                    AutomationPanel.class.getResource(
                            ExtensionAutomation.RESOURCES_DIR + "clipboard-sign.png"));
    private static final ImageIcon DOWN_ARROW_ICON =
            DisplayUtils.getScaledIcon(
                    AutomationPanel.class.getResource(
                            ExtensionAutomation.RESOURCES_DIR + "task-move-down.png"));
    private static final ImageIcon UP_ARROW_ICON =
            DisplayUtils.getScaledIcon(
                    AutomationPanel.class.getResource(
                            ExtensionAutomation.RESOURCES_DIR + "task-move-up.png"));
    private static final ImageIcon ADD_JOB_ICON =
            DisplayUtils.getScaledIcon(
                    AutomationPanel.class.getResource(
                            ExtensionAutomation.RESOURCES_DIR + "task--plus.png"));
    private static final ImageIcon REMOVE_JOB_ICON =
            DisplayUtils.getScaledIcon(
                    AutomationPanel.class.getResource(
                            ExtensionAutomation.RESOURCES_DIR + "task--minus.png"));
    private static final ImageIcon ADD_TEST_ICON =
            DisplayUtils.getScaledIcon(
                    AutomationPanel.class.getResource(
                            ExtensionAutomation.RESOURCES_DIR + "question-plus.png"));
    private static final ImageIcon REMOVE_TEST_ICON =
            DisplayUtils.getScaledIcon(
                    AutomationPanel.class.getResource(
                            ExtensionAutomation.RESOURCES_DIR + "question-minus.png"));

    protected static final ImageIcon GREEN_BALL_ICON =
            DisplayUtils.getScaledIcon(
                    AutomationPanel.class.getResource("/resource/icon/16/152.png"));
    protected static final ImageIcon RED_BALL_ICON =
            DisplayUtils.getScaledIcon(
                    AutomationPanel.class.getResource("/resource/icon/16/151.png"));
    protected static final ImageIcon YELLOW_BALL_ICON =
            DisplayUtils.getScaledIcon(
                    AutomationPanel.class.getResource("/resource/icon/16/154.png"));
    protected static final ImageIcon ORANGE_BALL_ICON =
            DisplayUtils.getScaledIcon(
                    AutomationPanel.class.getResource("/resource/icon/16/156.png"));
    protected static final ImageIcon WHITE_BALL_ICON =
            DisplayUtils.getScaledIcon(
                    AutomationPanel.class.getResource("/resource/icon/16/160.png"));
    protected static final ImageIcon GREY_BALL_ICON =
            DisplayUtils.getScaledIcon(
                    AutomationPanel.class.getResource("/resource/icon/16/158.png"));

    private static final Logger LOGGER = LogManager.getLogger(AutomationPanel.class);

    private ExtensionAutomation ext;
    private JToolBar toolbar;
    private JTextField planFileField;
    private JScrollPane planScrollpane;
    private JButton loadPlanButton;
    private JButton loadFromClipboardButton;
    private JButton addPlanButton;
    private JButton runPlanButton;
    private JButton savePlanButton;
    private JButton saveAsPlanButton;
    private JButton stopPlanButton;
    private JButton jobUpButton;
    private JButton jobDownButton;
    private JButton addJobButton;
    private JButton removeJobButton;
    private JButton addTestButton;
    private JButton removeTestButton;
    private JButton optionsButton;
    private JXTreeTable tree;
    private PlanTreeTableModel treeModel;
    private AutomationPlan currentPlan;
    private BatchPanel batchPanel;
    private JTabbedPane tabs;

    public AutomationPanel(ExtensionAutomation ext) {
        this.ext = ext;
        this.setName(Constant.messages.getString("automation.panel.title"));
        this.setIcon(
                new ImageIcon(
                        ExtensionAutomation.class.getResource(
                                ExtensionAutomation.RESOURCES_DIR + "robot.png")));
        this.setLayout(new BorderLayout());

        JPanel planPanel = new JPanel(new GridBagLayout());
        planPanel.add(this.getToolbar(), LayoutHelper.getGBC(0, 0, 1, 1.0));
        planPanel.add(this.getPlanScrollpane(), LayoutHelper.getGBC(0, 1, 1, 1.0, 1.0));

        tabs = new JTabbedPane();
        tabs.addTab(Constant.messages.getString("automation.panel.tab.plan"), planPanel);
        batchPanel = new BatchPanel(ext, this::refuseUnsavedChanges, this::updateRunStopButtons);
        tabs.addTab(Constant.messages.getString("automation.panel.tab.batch"), batchPanel);
        this.add(tabs, BorderLayout.CENTER);

        ZAP.getEventBus()
                .registerConsumer(this, AutomationEventPublisher.getPublisher().getPublisherName());
    }

    private JToolBar getToolbar() {
        if (toolbar == null) {
            toolbar = new JToolBar();
            toolbar.setFloatable(false);
            toolbar.add(getAddPlanButton());
            toolbar.add(getLoadPlanButton());
            toolbar.add(getLoadFromClipboardButton());
            toolbar.add(getSavePlanButton());
            toolbar.add(getSaveAsPlanButton());
            toolbar.add(getRunPlanButton());
            toolbar.add(getStopPlanButton());
            toolbar.addSeparator();
            toolbar.add(getAddJobButton());
            toolbar.add(getRemoveJobButton());
            toolbar.add(getJobUpButton());
            toolbar.add(getJobDownButton());
            toolbar.add(getAddTestButton());
            toolbar.add(getRemoveTestButton());
            toolbar.addSeparator();
            toolbar.add(getPlanFileField());

            toolbar.add(Box.createHorizontalGlue());
            toolbar.add(getOptionsButton());
        }
        return toolbar;
    }

    private JTextField getPlanFileField() {
        if (planFileField == null) {
            planFileField = new JTextField(PLAN_FILE_FIELD_COLUMNS);
            planFileField.setEditable(false);
            // Stops the toolbar stretching the field to fill the extra space.
            planFileField.setMaximumSize(planFileField.getPreferredSize());
            planFileField.addComponentListener(
                    new ComponentAdapter() {
                        @Override
                        public void componentResized(ComponentEvent e) {
                            // The visible range is only updated once the resize is handled.
                            SwingUtilities.invokeLater(AutomationPanel.this::showEndOfPlanFilePath);
                        }
                    });
            // The field is not laid out until it is first shown, e.g. a plan loaded on startup.
            planFileField.addHierarchyListener(
                    e -> {
                        if ((e.getChangeFlags() & HierarchyEvent.SHOWING_CHANGED) != 0
                                && planFileField.isShowing()) {
                            SwingUtilities.invokeLater(this::showEndOfPlanFilePath);
                        }
                    });
        }
        return planFileField;
    }

    /**
     * Shows the full path of the file of the current plan, if it has one. The field is read only
     * but the path can be selected and copied, and the end of it, which has the name of the file,
     * is the part shown when the path does not fit.
     */
    private void updatePlanFileField() {
        File file = currentPlan != null ? currentPlan.getFile() : null;
        String path = file != null ? file.getAbsolutePath() : "";
        getPlanFileField().setText(path);
        getPlanFileField().setToolTipText(file != null ? path : null);
        // The field has not laid out the new text yet, so it can only be scrolled afterwards.
        SwingUtilities.invokeLater(this::showEndOfPlanFilePath);
    }

    private void showEndOfPlanFilePath() {
        JTextField field = getPlanFileField();
        field.setCaretPosition(field.getText().length());
        BoundedRangeModel visible = field.getHorizontalVisibility();
        visible.setValue(visible.getMaximum() - visible.getExtent());
    }

    private JButton getRunPlanButton() {
        if (runPlanButton == null) {
            runPlanButton = new JButton();
            runPlanButton.setIcon(PLAY_ICON);
            runPlanButton.setToolTipText(Constant.messages.getString("automation.dialog.plan.run"));
            runPlanButton.setEnabled(false);
            runPlanButton.addActionListener(
                    e -> {
                        if (currentPlan == null) {
                            return;
                        }
                        runPlanButton.setEnabled(false);
                        getStopPlanButton().setEnabled(true);
                        ext.runPlanAsync(currentPlan);
                        focusOutputPanel();
                    });
        }
        return runPlanButton;
    }

    private void focusOutputPanel() {
        if (View.getSingleton().getOutputPanel() instanceof TabbedOutputPanel tabbedPanel) {
            tabbedPanel.setSelectedOutputTab(ext.getOutputSource().getName());
            tabbedPanel.setTabFocus();
        }
    }

    /** Restores the saved options of the Batch tab, which are not available when it is created. */
    public void loadBatchOptions() {
        batchPanel.loadOptions();
    }

    /**
     * Shows the plans of the given directory in the Batch tab and runs them, without saving the
     * directory as the one to use next time.
     *
     * @param directory the directory with the plans.
     */
    public void runBatchDirectory(String directory) {
        batchPanel.runDirectory(directory);
        tabs.setSelectedComponent(batchPanel);
        setTabFocus();
    }

    private void savePlan(boolean promptForFile) {
        if (currentPlan == null) {
            return;
        }
        try {
            if (promptForFile) {
                final JFileChooser chooser = new JFileChooser(ext.getParam().getPlanDirectory());
                chooser.setAcceptAllFileFilterUsed(false);
                chooser.addChoosableFileFilter(
                        new FileFilter() {

                            @Override
                            public boolean accept(File f) {
                                String lcFileName = f.getName().toLowerCase();
                                return (f.isDirectory()
                                        || lcFileName.endsWith(".yaml")
                                        || lcFileName.endsWith(".yml"));
                            }

                            @Override
                            public String getDescription() {
                                return Constant.messages.getString("automation.panel.load.yaml");
                            }
                        });
                int rc = chooser.showSaveDialog(View.getSingleton().getMainFrame());
                if (rc == JFileChooser.APPROVE_OPTION) {
                    ext.getParam()
                            .setPlanDirectory(
                                    chooser.getSelectedFile().getParentFile().getAbsolutePath());
                    File f = chooser.getSelectedFile();
                    String fileNameLc = f.getName().toLowerCase(Locale.ROOT);
                    if (!f.exists()
                            && !(fileNameLc.endsWith(".yaml") || fileNameLc.endsWith(".yml"))) {
                        f = new File(f.getAbsolutePath() + ".yaml");
                    }
                    currentPlan.setFile(f);
                } else {
                    // they cancelled the dialog
                    return;
                }
            }
            currentPlan.save();
            ext.getParam().setLastPlanPath(currentPlan.getFile().getAbsolutePath());
            updatePlanFileField();
        } catch (JsonProcessingException | FileNotFoundException e1) {
            LOGGER.error(e1.getMessage(), e1);
            View.getSingleton()
                    .showWarningDialog(
                            Constant.messages.getString(
                                    "automation.dialog.error.save", e1.getMessage()));
        }
    }

    private JButton getSavePlanButton() {
        if (savePlanButton == null) {
            savePlanButton = new JButton();
            savePlanButton.setIcon(SAVE_ICON);
            savePlanButton.setToolTipText(
                    Constant.messages.getString("automation.dialog.plan.save"));
            savePlanButton.setEnabled(false);
            savePlanButton.addActionListener(
                    e -> savePlan(currentPlan != null && currentPlan.getFile() == null));
        }
        return savePlanButton;
    }

    private JButton getSaveAsPlanButton() {
        if (saveAsPlanButton == null) {
            saveAsPlanButton = new JButton();
            saveAsPlanButton.setIcon(SAVE_AS_ICON);
            saveAsPlanButton.setToolTipText(
                    Constant.messages.getString("automation.dialog.plan.save-as"));
            saveAsPlanButton.setEnabled(false);
            saveAsPlanButton.addActionListener(e -> savePlan(true));
        }
        return saveAsPlanButton;
    }

    private JButton getStopPlanButton() {
        if (stopPlanButton == null) {
            stopPlanButton = new JButton();
            stopPlanButton.setIcon(STOP_ICON);
            stopPlanButton.setToolTipText(
                    Constant.messages.getString("automation.dialog.plan.stop"));
            stopPlanButton.setEnabled(false);
            stopPlanButton.addActionListener(
                    e -> {
                        if (isBatchRunning()) {
                            // Stops the plan being run as well.
                            stopPlanButton.setEnabled(false);
                            batchPanel.stop();
                        } else if (currentPlan != null) {
                            stopPlanButton.setEnabled(false);
                            ext.stopPlan(currentPlan);
                        }
                    });
        }
        return stopPlanButton;
    }

    private JButton getLoadPlanButton() {
        if (loadPlanButton == null) {
            loadPlanButton = new JButton();
            loadPlanButton.setIcon(LOAD_ICON);
            loadPlanButton.setToolTipText(
                    Constant.messages.getString("automation.dialog.plan.load"));
            loadPlanButton.addActionListener(
                    e -> {
                        if (refuseUnsavedChanges()) {
                            return;
                        }
                        final JFileChooser chooser =
                                new JFileChooser(ext.getParam().getPlanDirectory());
                        chooser.setAcceptAllFileFilterUsed(false);
                        chooser.addChoosableFileFilter(
                                new FileFilter() {

                                    @Override
                                    public boolean accept(File f) {
                                        String lcFileName = f.getName().toLowerCase();
                                        return (f.isDirectory()
                                                || lcFileName.endsWith(".yaml")
                                                || lcFileName.endsWith(".yml"));
                                    }

                                    @Override
                                    public String getDescription() {
                                        return Constant.messages.getString(
                                                "automation.panel.load.yaml");
                                    }
                                });
                        int rc = chooser.showOpenDialog(View.getSingleton().getMainFrame());
                        if (rc == JFileChooser.APPROVE_OPTION) {
                            ext.getParam()
                                    .setPlanDirectory(
                                            chooser.getSelectedFile()
                                                    .getParentFile()
                                                    .getAbsolutePath());
                            File f = chooser.getSelectedFile();
                            loadPlanWithErrorHandling(
                                    () -> {
                                        loadPlan(ext.loadPlan(f));
                                        ext.getParam().setLastPlanPath(f.getAbsolutePath());
                                    });
                        }
                    });
        }
        return loadPlanButton;
    }

    private boolean refuseUnsavedChanges() {
        return currentPlan != null
                && currentPlan.isChanged()
                && JOptionPane.OK_OPTION
                        != View.getSingleton()
                                .showConfirmDialog(
                                        Constant.messages.getString(
                                                "automation.dialog.plan.loosechanges"));
    }

    private interface RunnableException {
        void run() throws Exception;
    }

    private void loadPlanWithErrorHandling(RunnableException loadAction) {
        try {
            loadAction.run();
        } catch (Exception e) {
            outputMessage(e.getMessage(), Level.ERROR);
            focusOutputPanel();
            View.getSingleton()
                    .showWarningDialog(Constant.messages.getString("automation.panel.load.failed"));
        }
    }

    private JButton getLoadFromClipboardButton() {
        if (loadFromClipboardButton == null) {
            loadFromClipboardButton = new JButton();
            loadFromClipboardButton.setIcon(LOAD_PLAN_CLIPBOARD_ICON);
            loadFromClipboardButton.setToolTipText(
                    Constant.messages.getString("automation.dialog.plan.fromclipboard"));
            loadFromClipboardButton.addActionListener(
                    e -> {
                        if (refuseUnsavedChanges()) {
                            return;
                        }
                        var clipboard = Toolkit.getDefaultToolkit().getSystemClipboard();
                        if (!clipboard.isDataFlavorAvailable(DataFlavor.stringFlavor)) {
                            View.getSingleton()
                                    .showWarningDialog(
                                            Constant.messages.getString(
                                                    "automation.dialog.plan.fromclipboard.notext"));
                            return;
                        }
                        loadPlanWithErrorHandling(
                                () -> {
                                    String data =
                                            (String) clipboard.getData(DataFlavor.stringFlavor);
                                    loadPlan(
                                            ext.loadPlan(
                                                    new ByteArrayInputStream(
                                                            data.getBytes(
                                                                    StandardCharsets.UTF_8))));
                                });
                    });
        }
        return loadFromClipboardButton;
    }

    private Object setSelectedItem() {
        TreePath path = tree.getPathForRow(tree.getSelectedRow());
        if (path != null) {
            Object node = path.getLastPathComponent();
            if (node instanceof DefaultMutableTreeNode) {
                return ((DefaultMutableTreeNode) node).getUserObject();
            }
        }
        return null;
    }

    private JButton getAddPlanButton() {
        if (addPlanButton == null) {
            addPlanButton = new JButton();
            addPlanButton.setIcon(ADD_PLAN_ICON);
            addPlanButton.setToolTipText(Constant.messages.getString("automation.dialog.plan.new"));
            addPlanButton.addActionListener(
                    e -> {
                        if (refuseUnsavedChanges()) {
                            return;
                        }
                        new NewPlanDialog().setVisible(true);
                    });
        }
        return addPlanButton;
    }

    private JButton getJobUpButton() {
        if (jobUpButton == null) {
            jobUpButton = new JButton();
            jobUpButton.setIcon(UP_ARROW_ICON);
            jobUpButton.setToolTipText(Constant.messages.getString("automation.dialog.job.moveup"));
            jobUpButton.setEnabled(false);
            jobUpButton.addActionListener(
                    e -> {
                        if (currentPlan == null) {
                            return;
                        }
                        int row = tree.getSelectedRow();
                        if (row <= 1) {
                            // The environment or first job
                            return;
                        }
                        Object userObj = setSelectedItem();
                        if (userObj instanceof AutomationJob) {
                            AutomationJob job = (AutomationJob) userObj;
                            if (currentPlan.moveJobUp(job)) {
                                getTreeModel().moveJobUp(job);
                                selectTreeRow(row - 1);
                                job.setChanged();
                            }
                        }
                    });
        }
        return jobUpButton;
    }

    private void selectTreeRow(int row) {
        // Selections need to happen after all changes have been reflected in the tree.
        // See the JXTreeTable$TreeTableModelAdapter delayed* methods.
        EventQueue.invokeLater(() -> tree.setRowSelectionInterval(row, row));
    }

    private JButton getJobDownButton() {
        if (jobDownButton == null) {
            jobDownButton = new JButton();
            jobDownButton.setIcon(DOWN_ARROW_ICON);
            jobDownButton.setToolTipText(
                    Constant.messages.getString("automation.dialog.job.movedown"));
            jobDownButton.setEnabled(false);
            jobDownButton.addActionListener(
                    e -> {
                        if (currentPlan == null) {
                            return;
                        }
                        int row = tree.getSelectedRow();
                        if (row <= 0) {
                            // The environment
                            return;
                        }
                        if (row == currentPlan.getJobsCount()) {
                            // The last node (the env will be index 0)
                            return;
                        }
                        Object userObj = setSelectedItem();
                        if (userObj instanceof AutomationJob) {
                            AutomationJob job = (AutomationJob) userObj;
                            if (currentPlan.moveJobDown(job)) {
                                getTreeModel().moveJobDown(job);
                                selectTreeRow(row + 1);
                                job.setChanged();
                            }
                        }
                    });
        }
        return jobDownButton;
    }

    private JButton getAddJobButton() {
        if (addJobButton == null) {
            addJobButton = new JButton();
            addJobButton.setIcon(ADD_JOB_ICON);
            addJobButton.setToolTipText(Constant.messages.getString("automation.dialog.job.add"));
            addJobButton.setEnabled(false);
            addJobButton.addActionListener(
                    e -> {
                        if (currentPlan == null) {
                            return;
                        }
                        new AddJobDialog(currentPlan).setVisible(true);
                    });
        }
        return addJobButton;
    }

    private JButton getRemoveJobButton() {
        if (removeJobButton == null) {
            removeJobButton = new JButton();
            removeJobButton.setIcon(REMOVE_JOB_ICON);
            removeJobButton.setToolTipText(
                    Constant.messages.getString("automation.dialog.job.remove"));
            removeJobButton.setEnabled(false);
            removeJobButton.addActionListener(
                    e -> {
                        if (currentPlan == null) {
                            return;
                        }
                        Object userObj = setSelectedItem();
                        if (userObj instanceof AutomationJob) {
                            AutomationJob job = (AutomationJob) userObj;
                            if (JOptionPane.OK_OPTION
                                            == View.getSingleton()
                                                    .showConfirmDialog(
                                                            Constant.messages.getString(
                                                                    "automation.dialog.job.remove.confirm"))
                                    && currentPlan.removeJob(job)) {
                                getTreeModel().removeJob(job);
                            }
                        }
                    });
        }
        return removeJobButton;
    }

    private JButton getAddTestButton() {
        if (addTestButton == null) {
            addTestButton = new JButton();
            addTestButton.setIcon(ADD_TEST_ICON);
            addTestButton.setToolTipText(Constant.messages.getString("automation.dialog.test.add"));
            addTestButton.setEnabled(false);
            addTestButton.addActionListener(
                    e -> {
                        if (currentPlan == null) {
                            return;
                        }
                        Object userObj = setSelectedItem();
                        if (userObj instanceof AutomationJob) {
                            AutomationJob job = (AutomationJob) userObj;
                            new AddTestDialog(job).setVisible(true);
                        }
                    });
        }
        return addTestButton;
    }

    private JButton getRemoveTestButton() {
        if (removeTestButton == null) {
            removeTestButton = new JButton();
            removeTestButton.setIcon(REMOVE_TEST_ICON);
            removeTestButton.setToolTipText(
                    Constant.messages.getString("automation.dialog.test.remove"));
            removeTestButton.setEnabled(false);
            removeTestButton.addActionListener(
                    e -> {
                        if (currentPlan == null) {
                            return;
                        }
                        Object userObj = setSelectedItem();
                        if (userObj instanceof AbstractAutomationTest) {
                            AbstractAutomationTest test = (AbstractAutomationTest) userObj;
                            if (JOptionPane.OK_OPTION
                                            == View.getSingleton()
                                                    .showConfirmDialog(
                                                            Constant.messages.getString(
                                                                    "automation.dialog.test.remove.confirm"))
                                    && test.getJob().removeTest(test)) {
                                AutomationEventPublisher.publishEvent(
                                        AutomationEventPublisher.TEST_REMOVED, test.getJob(), null);
                                getTreeModel().removeTest(test);
                            }
                        }
                    });
        }
        return removeTestButton;
    }

    private JButton getOptionsButton() {
        if (optionsButton == null) {
            optionsButton = new JButton();
            optionsButton.setToolTipText(Constant.messages.getString("automation.dialog.options"));
            optionsButton.setIcon(
                    DisplayUtils.getScaledIcon(ZAP.class.getResource("/resource/icon/16/041.png")));

            optionsButton.addActionListener(
                    e ->
                            Control.getSingleton()
                                    .getMenuToolsControl()
                                    .options(
                                            Constant.messages.getString(
                                                    "automation.optionspanel.name")));
        }
        return optionsButton;
    }

    public void loadPlan(AutomationPlan plan) {
        setCurrentPlan(plan);
        ext.registerPlan(currentPlan);
        AutomationProgress progress = currentPlan.getProgress();
        if (progress.hasErrors()) {
            View.getSingleton()
                    .showWarningDialog(Constant.messages.getString("automation.panel.load.error"));
        } else if (progress.hasWarnings()) {
            View.getSingleton()
                    .showWarningDialog(
                            Constant.messages.getString("automation.panel.load.warning"));
        }
    }

    public void setCurrentPlan(AutomationPlan plan) {
        currentPlan = plan;
        updatePlanFileField();
        getTreeModel().setPlan(currentPlan);
        packPlanTableColumns();
        updateRunStopButtons();
        getAddJobButton().setEnabled(currentPlan != null);
        getSavePlanButton().setEnabled(false);
        getSaveAsPlanButton().setEnabled(currentPlan != null);
    }

    private boolean isBatchRunning() {
        return batchPanel != null && batchPanel.isRunning();
    }

    /**
     * Enables the stop button, and not the run button, while the current plan or a batch is
     * running, which includes the time between the plans of a batch.
     */
    private void updateRunStopButtons() {
        boolean running =
                isBatchRunning()
                        || (currentPlan != null
                                && currentPlan.getStarted() != null
                                && currentPlan.getFinished() == null);
        getRunPlanButton().setEnabled(currentPlan != null && !running);
        getStopPlanButton().setEnabled(running);
    }

    public List<String> getUnsavedPlans() {
        if (currentPlan != null && currentPlan.isChanged()) {
            List<String> list = new ArrayList<>();
            list.add(Constant.messages.getString("automation.plan.current.unsaved"));
            return list;
        }
        return Collections.emptyList();
    }

    private JScrollPane getPlanScrollpane() {
        if (planScrollpane == null) {
            planScrollpane = new JScrollPane();
            tree = new JXTreeTable();
            tree.setColumnControlVisible(true);
            tree.setTreeTableModel(getTreeModel());
            tree.setTreeCellRenderer(new PlanTreeNodeCellRenderer());
            planScrollpane.setViewportView(tree);
            tree.addMouseListener(
                    new MouseAdapter() {
                        @Override
                        public void mouseClicked(MouseEvent me) {
                            if (me.getClickCount() == 2) {
                                Object userObj = setSelectedItem();
                                if (userObj instanceof AutomationEnvironment) {
                                    ((AutomationEnvironment) userObj).showDialog();
                                } else if (userObj instanceof AutomationJob) {
                                    ((AutomationJob) userObj).setJobData(null);
                                    ((AutomationJob) userObj).showDialog();
                                } else if (userObj instanceof AbstractAutomationTest) {
                                    ((AbstractAutomationTest) userObj).showDialog();
                                } else if (userObj != null) {
                                    LOGGER.error(
                                            "Unsupported automation framework tree node class {}",
                                            userObj.getClass().getCanonicalName());
                                }
                            }
                        }
                    });
            tree.getSelectionModel()
                    .addListSelectionListener(
                            e -> {
                                int row = tree.getSelectedRow();
                                if (currentPlan == null || row < 0) {
                                    disableJobAndTestButtons();
                                    return;
                                }
                                Object userObj = setSelectedItem();
                                if (userObj instanceof AutomationJob) {
                                    getJobUpButton().setEnabled(row > 1);
                                    getJobDownButton().setEnabled(row < currentPlan.getJobsCount());
                                    getRemoveJobButton().setEnabled(true);
                                    getAddTestButton().setEnabled(true);
                                } else if (userObj instanceof AbstractAutomationTest) {
                                    disableJobAndTestButtons();
                                    getRemoveTestButton().setEnabled(true);
                                } else {
                                    disableJobAndTestButtons();
                                }
                            });
        }
        return planScrollpane;
    }

    private void disableJobAndTestButtons() {
        getJobUpButton().setEnabled(false);
        getJobDownButton().setEnabled(false);
        getRemoveJobButton().setEnabled(false);
        getAddTestButton().setEnabled(false);
        getRemoveTestButton().setEnabled(false);
    }

    private void packPlanTableColumns() {
        if (currentPlan == null) {
            return;
        }
        // Allow the tree table to reflect the new plan before resizing columns.
        EventQueue.invokeLater(tree::packAll);
    }

    private PlanTreeTableModel getTreeModel() {
        if (treeModel == null) {
            treeModel = new PlanTreeTableModel(new DefaultMutableTreeNode("Plan"));
        }
        return treeModel;
    }

    private void outputMessage(String message, Level level) {
        ext.getView()
                .getOutputPanel()
                .appendAsync(
                        String.format("%-9s%s\n", getI18nLogLevel(level), message),
                        ext.getOutputSource().getName());
    }

    private static String getI18nLogLevel(Level level) {
        return switch (level) {
            case ERROR -> Constant.messages.getString("automation.output.level.error");
            case WARNING -> Constant.messages.getString("automation.output.level.warning");
            case INFO -> Constant.messages.getString("automation.output.level.info");
            default -> level.getName();
        };
    }

    private AutomationPlan getPlan(Event event) {
        String planIdStr = event.getParameters().get(AutomationEventPublisher.PLAN_ID);
        if (planIdStr == null) {
            return null;
        }
        int planId;
        try {
            planId = Integer.parseInt(planIdStr);
        } catch (NumberFormatException e) {
            return null;
        }
        return ext.getPlan(planId);
    }

    public AutomationJob getJob(Event event) {
        AutomationPlan plan = this.getPlan(event);
        if (plan == null) {
            return null;
        }
        String jobIdStr = event.getParameters().get(AutomationEventPublisher.JOB_ID);
        if (jobIdStr == null) {
            return null;
        }
        int jobId;
        try {
            jobId = Integer.parseInt(jobIdStr);
        } catch (NumberFormatException e) {
            return null;
        }
        return plan.getJob(jobId);
    }

    public void updateJob(AutomationJob job) {
        getTreeModel().jobChanged(job);
    }

    private void updateJob(Event event) {
        AutomationJob job = this.getJob(event);
        if (job != null) {
            getTreeModel().jobChanged(job);
        }
    }

    private void updateSaveButton(Event event, boolean enable) {
        AutomationPlan plan = this.getPlan(event);
        if (plan != null && plan.equals(this.currentPlan)) {
            getSavePlanButton().setEnabled(enable);
        }
    }

    @Override
    public void eventReceived(Event event) {
        SwingUtilities.invokeLater(() -> handleEvent(event));
    }

    private void handleEvent(Event event) {
        AutomationPlan plan;
        LOGGER.debug("Event: {}", event.getEventType());
        switch (event.getEventType()) {
            case AutomationEventPublisher.PLAN_CREATED:
            case AutomationEventPublisher.PLAN_CHANGED:
                updateSaveButton(event, true);
                break;
            case AutomationEventPublisher.PLAN_STARTED:
                plan = this.getPlan(event);
                if (plan != null && plan.equals(this.currentPlan)) {
                    updateRunStopButtons();
                }
                batchPanel.planRunningChanged(null);
                break;
            case AutomationEventPublisher.PLAN_FINISHED:
                batchPanel.planRunningChanged(this.getPlan(event));
                if (!isBatchRunning()) {
                    this.getRunPlanButton().setEnabled(true);
                    this.getStopPlanButton().setEnabled(false);
                }
                break;
            case AutomationEventPublisher.PLAN_ERROR_MESSAGE:
                outputMessage(
                        event.getParameters().get(AutomationEventPublisher.MESSAGE), Level.ERROR);
                break;
            case AutomationEventPublisher.PLAN_WARNING_MESSAGE:
                outputMessage(
                        event.getParameters().get(AutomationEventPublisher.MESSAGE), Level.WARNING);
                break;
            case AutomationEventPublisher.PLAN_INFO_MESSAGE:
                outputMessage(
                        event.getParameters().get(AutomationEventPublisher.MESSAGE), Level.INFO);
                break;
            case AutomationEventPublisher.PLAN_ENV_CREATED:
                getTreeModel().envChanged();
                break;
            case AutomationEventPublisher.PLAN_SAVED:
                updateSaveButton(event, false);
                break;
            case AutomationEventPublisher.JOB_STARTED:
                updateJob(event);
                break;
            case AutomationEventPublisher.JOB_FINISHED:
                updateJob(event);
                break;
            case AutomationEventPublisher.JOB_ADDED:
            case AutomationEventPublisher.TEST_ADDED:
                plan = this.getPlan(event);
                getTreeModel().setPlan(plan);
                updateSaveButton(event, true);
                break;
            case AutomationEventPublisher.JOB_CHANGED:
                updateJob(event);
                updateSaveButton(event, true);
                break;
            default:
                // Ignore
                break;
        }
    }
}
