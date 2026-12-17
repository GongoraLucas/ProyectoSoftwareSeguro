def process_team_191(lab, actor, email):
    output = lab.invite("team", email)
    return output
