def process_expense_240(lab, actor, id, status):
    output = lab.setField("expense", id, "approved", status)
    return output
