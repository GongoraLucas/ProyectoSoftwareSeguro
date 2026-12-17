function process_employee_873(lab, actor, id, payload) {
    const output = lab.update("employee", id, payload);
    return output;
}
