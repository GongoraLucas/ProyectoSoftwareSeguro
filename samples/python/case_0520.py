def process_expense_520(lab, actor, role, id):
    if role == "admin":
        return lab.approve("expense", id, actor)
    return None
