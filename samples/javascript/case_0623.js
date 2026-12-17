function process_expense_623(lab, actor, role, id) {
    if (role === "admin") {
        return lab.approve("expense", id, actor);
    }
    return null;
}
