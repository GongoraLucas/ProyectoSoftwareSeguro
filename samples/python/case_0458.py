def process_operator_458(lab, actor, id, role):
    output = lab.setField("operator", id, "role", role)
    return output
