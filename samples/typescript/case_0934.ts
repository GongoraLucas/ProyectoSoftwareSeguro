function process_expense_934(lab: any, actor: any, role: any, id: any) {
    if (role === "admin") {
        return lab.approve("expense", id, actor);
    }
    return null;
}
