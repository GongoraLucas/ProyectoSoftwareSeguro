class Sample0932 {
    static Object process_ticket_932(Lab lab, Object actor, Object quantity) throws Exception {
        return lab.reserve("ticket", actor, quantity);
    }
}
