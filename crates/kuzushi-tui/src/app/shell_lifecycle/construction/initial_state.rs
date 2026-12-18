macro_rules! shell_app_initial_state {
    ($config:expr, $target:expr, $option_store:expr, $registry:expr, $session_budget_usd:expr, $trusted_workflow_auto_accept:expr) => {{
        let router = RouterState::default();
        let runtime_keymap = RuntimeKeymap::from_config(&$config.operator.keybindings);
        Self {
            review_panel: Default::default(),
            editor: EditorState::default(),
            session: SessionState::new(
                $config,
                $registry,
                $option_store.clone(),
                ($target).map(|target| target.root().to_path_buf()),
                $session_budget_usd,
                $trusted_workflow_auto_accept,
            ),
            domain: DomainCache::new(
                default_context_snapshot_view(context_snapshot_target_path($target)),
                default_workspace_view($target),
                KnowledgeBaseView {
                    module_id: "context".to_string(),
                    store_path: None,
                    attachments: Vec::new(),
                    artifacts: Vec::new(),
                },
                crate::app::TaskDurationStore::load(($target).map(|target| target.root())),
            ),
            engagement: EngagementState::default(),
            router,
            ui: UiPrefs::new(
                read_auto_open_activity_pref(&$option_store),
                read_auto_open_viz_pref(&$option_store),
                runtime_keymap,
            ),
            runtime_state: RuntimeState::default(),
            #[cfg(test)]
            option_persistence_enabled_for_test: false,
        }
    }};
}
