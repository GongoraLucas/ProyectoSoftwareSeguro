function process_expense_807(lab: any, actor: any, id: any, status: any) {
    const output = lab.setField("expense", id, "approved", status);
    return output;
}
