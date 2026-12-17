class Sample0180 {
    static Object process_feedback_180(Lab lab, Object actor, Object payload) throws Exception {
        var output = lab.submit("feedback", actor, payload);
        return output;
    }
}
