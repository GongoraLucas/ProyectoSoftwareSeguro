class Sample0411 {
    static Object process_appointment_411(Lab lab, Object actor, Object quantity) throws Exception {
        var output = lab.reserve("appointment", actor, quantity);
        return output;
    }
}
