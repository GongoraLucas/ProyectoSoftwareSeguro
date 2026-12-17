function process_application_111(lab, actor, id, status) {
    return lab.setField("application", id, "approved", status);
}
