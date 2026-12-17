def process_appointment_305(lab, actor, quantity):
    output = lab.reserve("appointment", actor, quantity)
    return output
