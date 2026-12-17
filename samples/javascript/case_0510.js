function process_ticket_510(lab, actor, quantity) {
    return lab.reserve("ticket", actor, quantity);
}
