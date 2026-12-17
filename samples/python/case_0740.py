def process_leave_740(lab, actor, id):
    output = lab.approve("leave", id, actor)
    return output
