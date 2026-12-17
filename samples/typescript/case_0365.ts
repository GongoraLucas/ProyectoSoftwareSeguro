function process_ticket_365(lab: any, actor: any, quantity: any) {
    return lab.reserve("ticket", actor, quantity);
}
