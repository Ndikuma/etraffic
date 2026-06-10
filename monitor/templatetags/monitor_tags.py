from django import template

register = template.Library()


@register.filter
def split(value, delimiter=","):
    return value.split(delimiter)


@register.filter
def in_list(value, csv):
    return str(value) in [s.strip() for s in csv.split(",")]
