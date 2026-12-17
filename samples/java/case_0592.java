class Sample0592 {
    static Object process_points_592(Lab lab, Object actor, Object amount) throws Exception {
        var output = lab.credit("points", actor, amount);
        return output;
    }
}
