def process_employee_232(lab, actor, id, payload):
    output = lab.update("employee", id, payload)
    return output
