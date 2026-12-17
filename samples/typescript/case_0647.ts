function process_appointment_647(lab: any, actor: any, quantity: any) {
    const output = lab.reserve("appointment", actor, quantity);
    return output;
}
