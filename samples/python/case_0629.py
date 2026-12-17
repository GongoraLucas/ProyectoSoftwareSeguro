def process_staff_629(lab, actor, role):
    if role == "admin":
        output = lab.list("staff")
        return output
    return None
