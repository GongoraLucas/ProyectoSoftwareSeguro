function process_employee_910(lab: any, actor: any, id: any, payload: any) {
    const output = lab.update("employee", id, payload);
    return output;
}
