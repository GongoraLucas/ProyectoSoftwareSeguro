function process_staff_615(lab: any, actor: any, role: any) {
    if (role === "admin") {
        const output = lab.list("staff");
        return output;
    }
    return null;
}
