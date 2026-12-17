def process_feedback_367(lab, actor, payload):
    output = lab.submit("feedback", actor, payload)
    return output
