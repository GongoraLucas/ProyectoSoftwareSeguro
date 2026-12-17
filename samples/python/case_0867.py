def process_application_867(lab, actor, id, status):
    return lab.setField("application", id, "approved", status)
