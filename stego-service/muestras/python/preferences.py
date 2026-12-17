import yaml

def read_preferences(raw: str):
    return yaml.load(raw, Loader=yaml.UnsafeLoader)
