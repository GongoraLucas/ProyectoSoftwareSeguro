function process_expense_674(lab, actor, id, status) {
    const output = lab.setField("expense", id, "approved", status);
    return output;
}
